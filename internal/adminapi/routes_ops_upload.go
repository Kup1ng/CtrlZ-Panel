package adminapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The upload routes of p6-ops 10.1: a file of up to 256 MiB comes in chunks of 1 MiB, lands in the inbox as <id>.part, and at :finish takes the name
// <sha256>.ctrlz that the worker's hand-over (6.2 item 1) looks for. Every file is opened through the one os.Root, so a name built from an id
// cannot leave the inbox, and a chunk is copied by a 32 KiB buffer so the 128 MiB admin container never holds one in memory.

const (
	chunkBytes  = 1 << 20
	maxUpload   = 256 << 20
	copyBufSize = 32 << 10
)

func partName(id uuid.UUID) string { return id.String() + ".part" }

func finalName(sum []byte) string { return hex.EncodeToString(sum) + ".ctrlz" }

// chunksOf is how many chunks a file of size bytes has.
func chunksOf(size int64) int { return int((size + chunkBytes - 1) / chunkBytes) }

func uploadView(u store.BundleUpload) gen.BundleUploadView {
	v := gen.BundleUploadView{
		Id: u.ID, SizeBytes: u.SizeBytes, Sha256: hex.EncodeToString(u.SHA256), NextChunk: u.NextChunk,
		State: gen.BundleUploadViewState(u.State), CreatedAt: u.CreatedAt.UTC(),
	}
	if u.ErrorCode != "" {
		v.ErrorCode = ptr(u.ErrorCode)
	}
	return v
}

// GetBundleUpload is GET /bundle-uploads: the admin's newest upload, so a new code resumes after the chunks that arrived (10.2). 204 when none.
func (s *Server) GetBundleUpload(ctx context.Context, _ gen.GetBundleUploadRequestObject) (gen.GetBundleUploadResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var u store.BundleUpload
	var found bool
	err = s.opsRead(ctx, func(g opsTx) error {
		var err error
		u, found, err = g.BundleUploadLatestOf(p.AdminID)
		return err
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return gen.GetBundleUpload204Response{}, nil
	}
	if u.State == "received" && s.inbox != nil {
		// A finish whose rename did not happen (the process stopped between the commit and the rename) leaves a received row with its file still
		// named .part, which the worker never takes. The page that resumes reads this route, so the hand-over is made again here; it is
		// idempotent and writes nothing the row says.
		_ = s.handOver(u)
	}
	return gen.GetBundleUpload200JSONResponse(uploadView(u)), nil
}

// StartBundleUpload is POST /bundle-uploads. The size is checked against the limit and against the free space of the inbox filesystem (twice the
// size plus a tenth of the filesystem, 6.2 item 3) before a row exists; one open upload per admin is kept by the table. Twice, because the
// import unpacks the file into the bundles tree, on the same volume, while the file is still in the inbox: with room for one copy only, the
// whole upload ran and was then refused.
func (s *Server) StartBundleUpload(ctx context.Context, req gen.StartBundleUploadRequestObject) (gen.StartBundleUploadResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	if s.inbox == nil {
		return nil, httpx.Unavailable()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	sum, err := hex.DecodeString(req.Body.Sha256)
	if err != nil || len(sum) != sha256.Size {
		return nil, errValidation("sha256", "invalid")
	}
	size := req.Body.SizeBytes
	if size <= 0 {
		return nil, errValidation("size_bytes", "invalid")
	}
	if size > maxUpload {
		return nil, httpx.New(http.StatusRequestEntityTooLarge, httpx.CodeUploadTooLarge)
	}
	space := diskSpace
	if s.d.diskSpace != nil {
		space = s.d.diskSpace
	}
	if free, total, ok := space(s.inbox.Name()); ok && free < 2*uint64(size)+total/10 {
		return nil, httpx.New(http.StatusInsufficientStorage, httpx.CodeNoSpace)
	}
	var id uuid.UUID
	err = s.ops(ctx, func(g opsTx) error {
		var err error
		if id, err = g.BundleUploadStart(p.AdminID, size, sum); err != nil {
			if errors.Is(err, store.ErrUploadOpen) {
				return errConflict(httpx.CodeUploadOpen)
			}
			return err
		}
		// The file is made inside the transaction, so a row never stands with no file to take its chunks, and a failed create rolls the row back.
		f, err := s.inbox.OpenFile(partName(id), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return errors.New("bundle upload: the inbox file cannot be made")
		}
		return f.Close()
	})
	if err != nil {
		return nil, err
	}
	return gen.StartBundleUpload201JSONResponse(gen.BundleUploadCreated{Id: id, ChunkBytes: chunkBytes}), nil
}

// PutBundleChunk is PUT /bundle-uploads/{id}/chunks/{n}. The body is streamed to the file at the chunk's offset; the row's counter moves only
// after the bytes are on disk, and only when it still says n, so a repeat or a second sender changes nothing.
func (s *Server) PutBundleChunk(ctx context.Context, req gen.PutBundleChunkRequestObject) (gen.PutBundleChunkResponseObject, error) {
	if s.inbox == nil {
		return nil, httpx.Unavailable()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	// The slot comes first and the row is read under it: a sender that read the row before another sender finished would otherwise pass the
	// order check with a stale counter and overwrite a chunk that is already counted.
	u, release, err := s.lockUpload(ctx, p.AdminID, req.Id)
	if err != nil {
		return nil, err
	}
	defer release()
	total := chunksOf(u.SizeBytes)
	if u.State != "open" || req.N != u.NextChunk || req.N >= total {
		return nil, errConflict(httpx.CodeChunkOrder)
	}

	want := int64(chunkBytes)
	if req.N == total-1 {
		want = u.SizeBytes - int64(req.N)*chunkBytes
	}
	if err := s.writeChunk(u.ID, int64(req.N)*chunkBytes, want, req.Body); err != nil {
		return nil, err
	}
	err = s.ops(ctx, func(g opsTx) error {
		ok, err := g.BundleUploadChunk(p.AdminID, u.ID, req.N)
		if err == nil && !ok {
			return errConflict(httpx.CodeChunkOrder)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.PutBundleChunk200JSONResponse(gen.ChunkAccepted{NextChunk: req.N + 1}), nil
}

// writeChunk copies exactly want bytes of body to the part file at off. A body that is shorter or longer is chunk_size, and nothing of it counts.
func (s *Server) writeChunk(id uuid.UUID, off, want int64, body io.Reader) error {
	if body == nil {
		return httpx.New(http.StatusUnprocessableEntity, httpx.CodeChunkSize)
	}
	f, err := s.inbox.OpenFile(partName(id), os.O_WRONLY, 0)
	if err != nil {
		return errors.New("bundle upload: the inbox file cannot be opened")
	}
	defer f.Close()
	// Exactly want bytes are written and never one more: a body that is too long is found by reading one byte past it, so the part file cannot
	// grow beyond the size of the upload and a correct resend of the last chunk leaves it the right length (O13-r1-4).
	n, err := io.CopyBuffer(io.NewOffsetWriter(f, off), io.LimitReader(body, want), make([]byte, copyBufSize))
	if err != nil {
		return bodyReadError(err)
	}
	if n != want {
		return httpx.New(http.StatusUnprocessableEntity, httpx.CodeChunkSize)
	}
	var extra [1]byte
	if m, err := io.ReadFull(body, extra[:]); m > 0 {
		return httpx.New(http.StatusUnprocessableEntity, httpx.CodeChunkSize)
	} else if err != nil && !errors.Is(err, io.EOF) {
		return bodyReadError(err)
	}
	if err := f.Sync(); err != nil {
		return errors.New("bundle upload: the inbox file cannot be synced")
	}
	return nil
}

// bodyReadError maps a body that stopped coming to chunk_size, the one answer a client can act on (send the chunk again): a read that timed out, a
// connection that closed inside the body, or a body past the limit of the pipeline. Anything else, a failed write to the disk included, stays
// the server's fault.
func bodyReadError(err error) error {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
		return httpx.New(http.StatusUnprocessableEntity, httpx.CodeChunkSize)
	}
	return err
}

// lockUpload takes the one chunk slot of an upload (a second sender is chunk_order) and reads the admin's row under it. The slot is keyed by the admin
// and the id, so an id that is not the admin's cannot hold a slot of anyone else. The caller releases it.
func (s *Server) lockUpload(ctx context.Context, admin, id uuid.UUID) (store.BundleUpload, func(), error) {
	key := [2]uuid.UUID{admin, id}
	if _, busy := s.chunkBusy.LoadOrStore(key, struct{}{}); busy {
		return store.BundleUpload{}, nil, errConflict(httpx.CodeChunkOrder)
	}
	release := func() { s.chunkBusy.Delete(key) }
	var u store.BundleUpload
	err := s.opsRead(ctx, func(g opsTx) error {
		var err error
		u, err = g.BundleUploadGetOf(admin, id)
		return err
	})
	if err != nil {
		release()
		return store.BundleUpload{}, nil, err
	}
	return u, release, nil
}

// handOver gives the finished file the name the worker looks for (6.2 item 1). It runs after the row is committed as received, never inside the
// transaction: a rename cannot be rolled back, so before the commit the worker could take a file whose row and audit entry then fail to commit
// (O13-r1-9, -12). A file that is not there is the worker's, which has taken it already, or a retry that the first rename answered; the row was
// judged before this call.
func (s *Server) handOver(u store.BundleUpload) error {
	if err := s.inbox.Rename(partName(u.ID), finalName(u.SHA256)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("bundle upload: the inbox file cannot be handed over")
	}
	return nil
}

// FinishBundleUpload is POST /bundle-uploads/{id}:finish. It hashes the part file, compares the hash with the one the admin gave at the start
// (upload_hash), closes the row as received with the audit row in the same transaction, and only after that commit renames the file to the name the
// worker looks for. A repeat on a received row makes the rename again.
func (s *Server) FinishBundleUpload(ctx context.Context, req gen.FinishBundleUploadRequestObject) (gen.FinishBundleUploadResponseObject, error) {
	if s.inbox == nil {
		return nil, httpx.Unavailable()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	u, release, err := s.lockUpload(ctx, p.AdminID, req.Id)
	if err != nil {
		return nil, err
	}
	defer release()
	if u.State == "received" {
		// A repeat of a finish whose answer was lost, or whose hand-over failed after the commit: the row is already closed and audited, and
		// only the rename can be missing.
		if err := s.handOver(u); err != nil {
			return nil, err
		}
		return gen.FinishBundleUpload202JSONResponse(uploadView(u)), nil
	}
	if u.State != "open" || u.NextChunk != chunksOf(u.SizeBytes) {
		return nil, errConflict(httpx.CodeChunkOrder)
	}

	got, err := s.hashPart(u.ID, u.SizeBytes)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, u.SHA256) {
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeUploadHash)
	}
	err = s.ops(ctx, func(g opsTx) error {
		ok, err := g.BundleUploadReceived(p.AdminID, u.ID)
		if err != nil {
			return err
		}
		if !ok {
			return errConflict(httpx.CodeChunkOrder)
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.BundleUpload{Upload: u.ID, SizeBytes: u.SizeBytes})
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := s.handOver(u); err != nil {
		return nil, err
	}
	u.State = "received"
	return gen.FinishBundleUpload202JSONResponse(uploadView(u)), nil
}

// hashPart reads the part file once with the same small buffer and returns its SHA-256. A file whose length is not the size the row names is
// refused as the hash mismatch it is.
func (s *Server) hashPart(id uuid.UUID, size int64) ([]byte, error) {
	// OpenFile and not Open: the keyring lint reads every selector named Open and cannot type an os.Root.
	f, err := s.inbox.OpenFile(partName(id), os.O_RDONLY, 0)
	if err != nil {
		return nil, errors.New("bundle upload: the inbox file cannot be opened")
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.CopyBuffer(h, io.LimitReader(f, size+1), make([]byte, copyBufSize))
	if err != nil {
		return nil, errors.New("bundle upload: the inbox file cannot be read")
	}
	if n != size {
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeUploadHash)
	}
	return h.Sum(nil), nil
}

// DeleteBundleUpload is DELETE /bundle-uploads/{id}: the row and its part file. A received upload is the worker's and is not found here.
func (s *Server) DeleteBundleUpload(ctx context.Context, req gen.DeleteBundleUploadRequestObject) (gen.DeleteBundleUploadResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.ops(ctx, func(g opsTx) error {
		ok, err := g.BundleUploadDelete(p.AdminID, req.Id)
		return orNotFound(err, ok)
	})
	if err != nil {
		return nil, err
	}
	if s.inbox != nil {
		// A part file that is already gone is the normal case of a row that never got one; any other failure leaves a stray file that the
		// worker's inbox sweep removes (6.2), so it is not a reason to refuse a delete that already happened.
		_ = s.inbox.Remove(partName(req.Id))
	}
	return gen.DeleteBundleUpload204Response{}, nil
}
