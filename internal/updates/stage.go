package updates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// This file is items 2 to 4 of p6-ops 6.2: a file of the inbox is read with the archive reader into a staging directory, judged, made
// durable and renamed to bundles/<kind>/<version>/ with its row. Nothing under bundles/<kind>/ changes before the file has passed.

var errKindRefused = errors.New("updates: kind refused on import")

// importResult is what one file came to.
type importResult struct {
	// kind and class are known once the signature has passed (the archive reader tells the kind before a file is read).
	kind  Kind
	class Class
	// code is why the file was refused or its import failed; empty for a file that was staged.
	code Code
	// held is the reason of a held import.
	held string
	// version is the version the importer made active, 0 when none.
	version int64
	// staged says a new version of the kind is in the tree.
	staged bool
	// noSpace says the file did not fit and stays in the inbox for later.
	noSpace bool
	// m is the verified manifest of a staged file.
	m *Manifest
	// err is a failure of the machinery itself (a store that is down, a lost lease, a missing root): the file is kept and the pass stops.
	err error
}

// classify maps what the archive reader refused to the codes of 6.6. A signature that does not verify, a grant the root does not hold
// and a kind that its payload type does not name are `signature`; an expired manifest, a replay and a manifest dated ahead are
// `not_fresh`; the rest of a malformed file is `bad_file`.
func classify(err error) Code {
	switch {
	case errors.Is(err, errKindRefused):
		return CodeKindRefused
	case errors.Is(err, manifest.ErrManifestExpired), errors.Is(err, manifest.ErrFuture), errors.Is(err, manifest.ErrRollback):
		return CodeNotFresh
	case errors.Is(err, manifest.ErrRootExpired):
		return CodeRootExpired
	case errors.Is(err, manifest.ErrRoleExpired):
		return CodeGrantExpired
	case errors.Is(err, manifest.ErrThreshold), errors.Is(err, manifest.ErrNoRole), errors.Is(err, manifest.ErrRoleMismatch),
		errors.Is(err, manifest.ErrKindMismatch), errors.Is(err, manifest.ErrTooManySignatures), errors.Is(err, manifest.ErrBadRoot),
		errors.Is(err, manifest.ErrNoExpiry):
		return CodeSignature
	}
	return CodeBadFile
}

// checkSpace is the rule of 6.2 item 3: the file's size and 10 percent of the filesystem must be free before a byte is staged.
func (e *Engine) checkSpace(size int64) bool {
	free, total, err := e.space(e.cfg.BundlesDir)
	if err != nil || total == 0 {
		return false
	}
	need := uint64(size) + total/10
	return free >= need
}

// highestOf is the highest version of a kind in `bundles`, whatever its state: a version a failed import used is used.
func (e *Engine) highestOf(ctx context.Context, k Kind) (uint64, error) {
	var v uint64
	err := e.db.Do(ctx, func(tx Tx) error {
		rows, err := tx.BundlesOfKind(KindName(k), 1)
		if err != nil {
			return err
		}
		if len(rows) > 0 && rows[0].Version > 0 {
			v = uint64(rows[0].Version)
		}
		return nil
	})
	return v, err
}

// renewReader counts what it passes and renews the lease once a minute, so the import of a 4 GiB file does not outlive its lease.
type renewReader struct {
	r    io.Reader
	ctx  context.Context
	e    *Engine
	last time.Time
	err  error
}

func (r *renewReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if now := r.e.now(); now.Sub(r.last) > time.Minute {
		r.last = now
		if err := r.e.renew(r.ctx); err != nil {
			r.err = err
			return 0, err
		}
	}
	return r.r.Read(p)
}

// hashedFile writes to a file and to a hash, so the hash of manifest.json is the hash of the bytes in the directory.
type hashedFile struct {
	f *os.File
	h hash.Hash
}

func (w hashedFile) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.h.Write(p[:n])
	return n, err
}
func (w hashedFile) Close() error { return w.f.Close() }

// importArchive reads one archive file that is not yet in the tree (r holds size bytes whose name is the SHA-256 want) and stages it.
// It never deletes the inbox file: the caller does, once it knows the outcome.
func (e *Engine) importArchive(ctx context.Context, r io.Reader, size int64, want []byte, origin Origin) (res importResult) {
	if !e.checkSpace(size) {
		res.noSpace = true
		return res
	}
	now := e.now()
	root, err := trust.ReadRootFile(filepath.Join(e.cfg.TrustDir, "root.json"))
	if err != nil {
		// A host with no readable root is not a bad file: the upload is kept until the host is installed.
		res.err = errors.New("updates: the root of trust cannot be read")
		return res
	}
	keys, err := trust.ReadCatalogKeys(e.cfg.TrustDir)
	if err != nil {
		res.err = errors.New("updates: catalog-keys.json cannot be read")
		return res
	}
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		res.err = err
		return res
	}
	defer br.Close()
	stg, err := newStaging(br, "")
	if err != nil {
		res.err = err
		return res
	}
	committed := false
	defer func() {
		if !committed {
			removeAll(br, stg)
		}
	}()

	var dbErr error
	highest := func(k Kind) uint64 {
		res.kind = k
		v, err := e.highestOf(ctx, k)
		if err != nil {
			// A store that cannot say what it holds must not switch the rollback check off: a value no manifest reaches refuses the file,
			// and dbErr turns that refusal into a machinery error below.
			dbErr = err
			return math.MaxUint64
		}
		return v
	}
	manifestHash := sha256.New()
	open := func(p string, n uint64) (io.WriteCloser, error) {
		if refusedOnImport(res.kind) {
			return nil, errKindRefused
		}
		f, err := createIn(br, stg, p)
		if err != nil {
			return nil, err
		}
		if p == manifest.ArchiveManifestName {
			return hashedFile{f: f, h: manifestHash}, nil
		}
		return f, nil
	}
	whole := sha256.New()
	src := io.TeeReader(&renewReader{r: r, ctx: ctx, e: e, last: now}, whole)
	m, err := manifest.ReadArchive(src, root, signv1.Kind_KIND_UNSPECIFIED, now.Unix(), highest, open)
	if res.kind != signv1.Kind_KIND_UNSPECIFIED {
		res.class, _ = ClassOfKind(res.kind)
	}
	if err != nil {
		switch {
		case dbErr != nil:
			res.err = errors.New("updates: the store could not say the highest version")
		case ctx.Err() != nil, errors.Is(err, errLeaseLost):
			res.err = errors.New("updates: the import was cut short")
		default:
			res.code = classify(err)
		}
		return res
	}
	if !bytes.Equal(whole.Sum(nil), want) {
		// The name of an inbox file is the hash of its bytes (6.2 item 1). A file that does not match it was changed on its way in, or is
		// not what its writer said.
		res.code = CodeBadFile
		return res
	}
	if m.Version == 0 || m.Version > math.MaxInt64 {
		res.code = CodeBadFile
		return res
	}
	signer, code := signerOf(br, stg, root, keys)
	if code != "" {
		res.code = code
		return res
	}
	paths := []string{manifest.ArchiveManifestName}
	for _, f := range m.Files {
		paths = append(paths, f.Path)
	}
	if err := syncTree(br, stg, paths); err != nil {
		res.err = errors.New("updates: the staged files could not be made durable")
		return res
	}
	in := commitInput{
		stg: stg, m: m, archive: want, manifestSum: manifestHash.Sum(nil), size: size, signer: signer, origin: origin, now: now,
	}
	out, err := e.commit(ctx, br, in)
	if err != nil {
		res.err = err
		return res
	}
	committed = out.moved
	res.code = out.code
	res.staged = out.staged
	res.m = m
	return res
}

// signerOf says who signed the staged manifest, for the `signer` column and for the rule of 6.2 item 3 of the catalog role: a key id in the
// panel's list or the offline list of catalog-keys.json, and none else (CAT 13). A bundle of the bundle role is offline by construction,
// which the archive reader has proven.
func signerOf(br *os.Root, stg string, root *signv1.Root, keys trust.CatalogKeys) (string, Code) {
	raw, err := readSmall(br, stg+"/"+manifest.ArchiveManifestName, manifest.MaxArchiveManifest)
	if err != nil {
		return "", CodeBadFile
	}
	env, err := trust.DecodeEnvelope(raw)
	if err != nil {
		return "", CodeBadFile
	}
	role, ok := manifest.RoleFor(env.PayloadType)
	if !ok {
		return "", CodeBadFile
	}
	if role != signv1.Role_ROLE_CATALOG {
		return "offline", ""
	}
	var grant *signv1.RoleGrant
	for _, g := range root.Roles {
		if g.Role == role {
			grant = g
		}
	}
	if grant == nil {
		return "", CodeSignature
	}
	in := func(list []string, id string) bool {
		for _, x := range list {
			if x == id {
				return true
			}
		}
		return false
	}
	for _, s := range env.Signatures {
		granted := false
		for _, k := range grant.KeyIds {
			if bytes.Equal(k, s.KeyId) {
				granted = true
			}
		}
		if !granted {
			continue
		}
		id := hex.EncodeToString(s.KeyId)
		switch {
		case in(keys.Panel, id):
			return "panel", ""
		case in(keys.Offline, id):
			return "offline", ""
		}
	}
	return "", CodeSignature
}

type commitInput struct {
	stg         string
	m           *Manifest
	archive     []byte
	manifestSum []byte
	size        int64
	signer      string
	origin      Origin
	now         time.Time
}

type commitOutput struct {
	// staged says a version was added or put back; moved says the staging directory was renamed into the tree.
	staged, moved bool
	code          Code
}

// commit is item 4: the row and the directory of one version. The same version with the same manifest changes nothing (but a row failed
// with files_missing, which is staged again), and another manifest of the same version is `version_conflict`.
func (e *Engine) commit(ctx context.Context, br *os.Root, in commitInput) (commitOutput, error) {
	var out commitOutput
	kn := KindName(in.m.Kind)
	version := int64(in.m.Version)
	final := versionDir(in.m.Kind, in.m.Version)
	place := func() error {
		// A directory with no row is garbage by item 7, and one with a failed row is being replaced: either way the old one goes first.
		removeAll(br, final)
		if err := br.MkdirAll(kn, 0o755); err != nil {
			return err
		}
		return br.Rename(in.stg, final)
	}
	err := e.db.Do(ctx, func(tx Tx) error {
		out = commitOutput{}
		existing, err := tx.BundleGet(kn, version)
		switch {
		case err == nil:
			if !bytes.Equal(existing.ManifestSHA256, in.manifestSum) {
				out.code = CodeVersionClash
				return nil
			}
			if existing.State != "failed" || existing.ErrorCode != string(CodeFilesMissing) {
				return nil // the same file again: nothing changes
			}
			if err := place(); err != nil {
				return err
			}
			out.moved, out.staged = true, true
			_, err := tx.BundleSetState(existing.ID, "staged", nil, "")
			return err
		case errors.Is(err, store.ErrNotFound):
		default:
			return err
		}
		min := int64(in.m.MinVersion)
		var built, expires *time.Time
		if in.m.CreatedAt > 0 {
			t := time.Unix(in.m.CreatedAt, 0).UTC()
			built = &t
		}
		if in.m.ExpiresAt > 0 {
			t := time.Unix(in.m.ExpiresAt, 0).UTC()
			expires = &t
		}
		if _, err := tx.BundleStage(store.BundleStage{
			Kind: kn, Version: version, SHA256: in.archive, ManifestSHA256: in.manifestSum, StoreRef: final, MinVersion: &min,
			Tag: in.m.Tag, Origin: string(in.origin), Signer: in.signer, SizeBytes: in.size, BuiltAt: built, ExpiresAt: expires,
		}); err != nil {
			return err
		}
		if err := place(); err != nil {
			return err
		}
		out.moved, out.staged = true, true
		return nil
	})
	if err != nil {
		if out.moved {
			// The row did not commit; the directory without a row is garbage and the next start would remove it. Remove it now so
			// the retry from the inbox finds nothing in its way.
			removeAll(br, final)
		}
		return commitOutput{}, err
	}
	return out, nil
}
