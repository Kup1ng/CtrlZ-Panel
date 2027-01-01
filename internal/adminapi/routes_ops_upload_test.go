package adminapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
)

// fileOf is a file of size bytes and the hex of its SHA-256.
func fileOf(size int) ([]byte, string) {
	b := bytes.Repeat([]byte("ctrlz"), size/5+1)[:size]
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:])
}

func startUpload(r *opsRig, size int, sha string) gen.BundleUploadCreated {
	r.t.Helper()
	var c gen.BundleUploadCreated
	r.post("/bundle-uploads", gen.BundleUploadStart{SizeBytes: int64(size), Sha256: sha}).want(201, "").into(&c)
	return c
}

func TestOpsUploadRefusesWhatCannotFit(t *testing.T) {
	r := newOpsRig(t)
	_, sha := fileOf(10)
	r.post("/bundle-uploads", gen.BundleUploadStart{SizeBytes: 256<<20 + 1, Sha256: sha}).want(413, "upload_too_large")
	r.s.d.diskSpace = func(string) (uint64, uint64, bool) { return 1 << 20, 100 << 20, true }
	r.post("/bundle-uploads", gen.BundleUploadStart{SizeBytes: 5 << 20, Sha256: sha}).want(507, "no_space")
	if len(r.f.uploads) != 0 || len(r.inboxFiles()) != 0 {
		t.Fatalf("a refusal left a row or a file: %v", r.inboxFiles())
	}
	// Room for one copy is not enough: the import writes a second one while the file is still in the inbox.
	r.s.d.diskSpace = func(string) (uint64, uint64, bool) { return 18 << 20, 100 << 20, true }
	r.post("/bundle-uploads", gen.BundleUploadStart{SizeBytes: 5 << 20, Sha256: sha}).want(507, "no_space")
	// The same size with room for both and a tenth of the filesystem on top.
	r.s.d.diskSpace = func(string) (uint64, uint64, bool) { return 30 << 20, 100 << 20, true }
	startUpload(r, 5<<20, sha)
}

func TestOpsUploadKeepsOneOpenUploadPerAdmin(t *testing.T) {
	r := newOpsRig(t)
	_, sha := fileOf(10)
	startUpload(r, 10, sha)
	r.post("/bundle-uploads", gen.BundleUploadStart{SizeBytes: 10, Sha256: sha}).want(409, "upload_open")
	var v gen.BundleUploadView
	r.get("/bundle-uploads").want(200, "").into(&v)
	if v.State != "open" || v.NextChunk != 0 {
		t.Fatalf("view = %+v", v)
	}
	// Another admin's upload is not found.
	other := r.router(uuid.New())
	r.doAs(other, "GET", "/bundle-uploads", nil, "application/json").want(204, "")
	r.doAs(other, "POST", "/bundle-uploads/"+v.Id.String()+":finish", nil, "application/json").want(404, "not_found")
	r.doAs(other, "DELETE", "/bundle-uploads/"+v.Id.String(), nil, "application/json").want(404, "not_found")
	r.doAs(other, "PUT", "/bundle-uploads/"+v.Id.String()+"/chunks/0", make([]byte, 10), "application/octet-stream").want(404, "not_found")
}

func TestOpsUploadChunksInOrderThenFinishHandsTheFileToTheWorker(t *testing.T) {
	r := newOpsRig(t)
	file, sha := fileOf(2<<20 + 100)
	c := startUpload(r, len(file), sha)
	if c.ChunkBytes != 1<<20 {
		t.Fatalf("chunk_bytes = %d", c.ChunkBytes)
	}
	if !slices.Contains(r.inboxFiles(), c.Id.String()+".part") {
		t.Fatalf("inbox = %v", r.inboxFiles())
	}
	// Out of order, and the wrong size, count nothing.
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/1", file[1<<20:2<<20]).want(409, "chunk_order")
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file[:1<<19]).want(422, "chunk_size")
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", append(slices.Clone(file[:1<<20]), 0)).want(422, "chunk_size")
	if r.f.uploads[0].NextChunk != 0 {
		t.Fatalf("a refused chunk was counted: %d", r.f.uploads[0].NextChunk)
	}
	var acc gen.ChunkAccepted
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file[:1<<20]).want(200, "").into(&acc)
	if acc.NextChunk != 1 {
		t.Fatalf("next_chunk = %d", acc.NextChunk)
	}
	// A repeat of a counted chunk is out of order, not a second write.
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file[:1<<20]).want(409, "chunk_order")
	// Finish before the last chunk is out of order too.
	r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(409, "chunk_order")
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/1", file[1<<20:2<<20]).want(200, "")
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/2", file[2<<20:]).want(200, "")
	var v gen.BundleUploadView
	r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(202, "").into(&v)
	if v.State != "received" {
		t.Fatalf("state = %s", v.State)
	}
	got, err := os.ReadFile(filepath.Join(r.inbox, sha+".ctrlz"))
	if err != nil || !bytes.Equal(got, file) {
		t.Fatalf("the inbox file is not the upload: %v", err)
	}
	if slices.Contains(r.inboxFiles(), c.Id.String()+".part") {
		t.Fatal("the part file is still there")
	}
	if a := r.auditActions(); len(a) != 1 || a[0] != "bundle.upload" {
		t.Fatalf("audit = %v", a)
	}
	// A received upload is the worker's: the admin cannot drop it.
	r.delete("/bundle-uploads/"+c.Id.String()).want(404, "not_found")
}

func TestOpsUploadFinishRefusesAWrongHashAndDeleteClearsTheFile(t *testing.T) {
	r := newOpsRig(t)
	file, _ := fileOf(1000)
	_, other := fileOf(999)
	c := startUpload(r, len(file), other)
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file).want(200, "")
	r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(422, "upload_hash")
	if len(r.auditActions()) != 0 || len(r.inboxFiles()) != 1 {
		t.Fatalf("a refused finish changed %v %v", r.auditActions(), r.inboxFiles())
	}
	r.delete("/bundle-uploads/"+c.Id.String()).want(204, "")
	if len(r.inboxFiles()) != 0 || len(r.f.uploads) != 0 {
		t.Fatalf("delete left %v %v", r.inboxFiles(), r.f.uploads)
	}
	r.get("/bundle-uploads").want(204, "")
}

func TestOpsUploadWithoutAnInboxIsUnavailable(t *testing.T) {
	r := newOpsRig(t)
	r.s.inbox = nil
	_, sha := fileOf(10)
	r.post("/bundle-uploads", gen.BundleUploadStart{SizeBytes: 10, Sha256: sha}).want(503, "service_unavailable")
}

// O13-r1-4 and -14: the last chunk is shorter than a megabyte. A body that is too long must not leave a byte past the size in the part file, or a
// correct resend would still end in upload_hash.
//
// Fails if: writeChunk copies one byte more than it was asked for before it judges the length.
func TestOpsUploadAnOverlongLastChunkDoesNotSpoilTheFile(t *testing.T) {
	r := newOpsRig(t)
	file, sha := fileOf(1<<20 + 100)
	c := startUpload(r, len(file), sha)
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file[:1<<20]).want(200, "")
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/1", append(slices.Clone(file[1<<20:]), 0)).want(422, "chunk_size")
	if st, err := os.Stat(filepath.Join(r.inbox, c.Id.String()+".part")); err != nil || st.Size() > int64(len(file)) {
		t.Fatalf("the part file is %v bytes after a refused chunk (%v), more than the %d of the upload", st.Size(), err, len(file))
	}
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/1", file[1<<20:]).want(200, "")
	r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(202, "")
	got, err := os.ReadFile(filepath.Join(r.inbox, sha+".ctrlz"))
	if err != nil || !bytes.Equal(got, file) {
		t.Fatalf("the inbox file is not the upload: %v", err)
	}
}

// O13-r1-9 and -12: the file goes to the worker only after the row and its audit entry are committed.
//
// Fails if: the rename is made inside the transaction, so a commit that fails leaves the worker a file whose upload has no audit row.
func TestOpsUploadAFinishThatCannotCommitHandsNothingToTheWorker(t *testing.T) {
	r := newOpsRig(t)
	file, sha := fileOf(1000)
	c := startUpload(r, len(file), sha)
	r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file).want(200, "")
	r.f.commitErr = errors.New("the commit failed")
	r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(500, "")
	if slices.Contains(r.inboxFiles(), sha+".ctrlz") || !slices.Contains(r.inboxFiles(), c.Id.String()+".part") {
		t.Fatalf("inbox = %v: the file was handed over before the commit", r.inboxFiles())
	}
}

// A finish whose rename did not happen after the commit (the process stopped between the two) leaves a received row and a .part file, which the
// worker never takes. A repeat of the finish, and a read of the upload by the page that resumes, make the rename.
//
// Fails if: a received row is answered chunk_order, or nothing repairs the missing rename.
func TestOpsUploadAReceivedRowWhoseRenameIsMissingIsRepaired(t *testing.T) {
	for _, via := range []string{"finish", "get"} {
		r := newOpsRig(t)
		file, sha := fileOf(1000)
		c := startUpload(r, len(file), sha)
		r.putRaw("/bundle-uploads/"+c.Id.String()+"/chunks/0", file).want(200, "")
		r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(202, "")
		if err := os.Rename(filepath.Join(r.inbox, sha+".ctrlz"), filepath.Join(r.inbox, c.Id.String()+".part")); err != nil {
			t.Fatal(err)
		}
		if via == "finish" {
			r.post("/bundle-uploads/"+c.Id.String()+":finish", nil).want(202, "")
		} else {
			r.get("/bundle-uploads").want(200, "")
		}
		if got, err := os.ReadFile(filepath.Join(r.inbox, sha+".ctrlz")); err != nil || !bytes.Equal(got, file) {
			t.Errorf("%s: the file was not handed over: %v", via, err)
		}
		if a := r.auditActions(); len(a) != 1 {
			t.Errorf("%s: audit = %v, want the one row of the first finish", via, a)
		}
	}
}
