package updates

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	// signer is who signed the staged manifest: signerOffline or signerPanel (the `signer` column of the file's row, p6-catalog 13). It is
	// empty until the signature has been judged.
	signer string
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
//
// wantKind is the kind the file must be, or KIND_UNSPECIFIED for any: the mirror fetch asks for the kind of the hint that named the file, so
// a mirror that answers the hint of one class with a bundle of another cannot reach that class's importer (6.1: a hint is only a hint).
func (e *Engine) importArchive(ctx context.Context, r io.Reader, size int64, want []byte, origin Origin, wantKind Kind) (res importResult) {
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
		v, own, seen, err := e.highestSeen(ctx, k, want)
		if seen {
			// The very bytes of this file are already a row of the kind: it is the same file again (6.2 item 4: nothing changes), and not a
			// replay. A kind that the panel publishes has moved on to a higher version since this file was imported, so the check below
			// would call it a rollback and count a failure for a file that is in use. The check is held to the file's own version, not
			// switched off: commit answers unchanged for such a file, so an old file whose row retention has not yet dropped cannot be
			// sent to an importer again and published as the newest version (O3b-r2-4).
			return own
		}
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
	rr := &renewReader{r: r, ctx: ctx, e: e, last: now}
	src := io.TeeReader(rr, whole)
	m, err := manifest.ReadArchive(src, root, wantKind, now.Unix(), highest, open)
	if res.kind != signv1.Kind_KIND_UNSPECIFIED {
		res.class, _ = ClassOfKind(res.kind)
	}
	if err != nil {
		switch {
		case dbErr != nil:
			res.err = fmt.Errorf("updates: the store could not say the highest version: %w", errStoreBlink)
		case ctx.Err() != nil, rr.err != nil, errors.Is(err, errLeaseLost):
			// The archive reader drops the error of the reader under it (a short read is only "truncated"), so the renewal that failed is
			// read from rr, not from err. %w keeps errLeaseLost visible: Tick ends the pass, and a lease lost or a store that blinked says
			// nothing about a good file, which is no bad_file and no strike (O3b-r4-1).
			cause := err
			if rr.err != nil {
				cause = rr.err
				if !errors.Is(cause, errLeaseLost) {
					// A plain store error from the renewal: marked, so it is no strike either (O3b-r5-2).
					cause = errors.Join(errStoreBlink, cause)
				}
			}
			res.err = fmt.Errorf("updates: the import was cut short: %w", cause)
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
	if !rowFits(m) {
		// A signed manifest that the table cannot hold would fail at the insert on every pass, and the file would sit first in the inbox for
		// ever: it is refused here as what it is, a bad file.
		res.code = CodeBadFile
		return res
	}
	signer, code := signerOf(br, stg, root, keys)
	if code != "" {
		res.code = code
		return res
	}
	res.signer = signer
	if offlineOnly(res.kind) && signer != signerOffline {
		// The panel's own key signed a filters or services bundle. The archive reader has proven the signature, so the file is a real bundle
		// of someone who holds catalog_key, and that key signs only geoip and dnsroot (p6-catalog 13). It is refused here, before commit, and
		// not after it: a row would claim its version, and the rollback check would then refuse every genuine offline bundle below it, which
		// is the very use a thief of the online key would make of a bundle he can sign (CB1-r1-1, r1-6). No row, no importer call.
		res.code = CodeSignature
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
//
// Only a signature that verifies counts. The archive reader accepts an envelope once enough signatures verify and skips the rest, so a key
// id that sits in the envelope beside a good signature proves nothing: CAT refuses a filters or services bundle by this column, and an
// attacker who holds the online catalog_key must not be able to name an offline key id in front of his own signature and be written down as
// offline. A key listed in both files is the panel's, the lesser of the two.
func signerOf(br *os.Root, stg string, root *signv1.Root, keys trust.CatalogKeys) (string, Code) {
	raw, err := readSmall(br, stg+"/"+manifest.ArchiveManifestName, manifest.MaxArchiveManifest)
	if err != nil {
		return "", CodeBadFile
	}
	env, err := trust.DecodeManifestEnvelope(raw)
	if err != nil {
		return "", CodeBadFile
	}
	role, ok := manifest.RoleFor(env.PayloadType)
	if !ok {
		return "", CodeBadFile
	}
	if role != signv1.Role_ROLE_CATALOG {
		return signerOffline, ""
	}
	// The first grant of the role, as the verifier takes it.
	var grant *signv1.RoleGrant
	for _, g := range root.Roles {
		if g.Role == role {
			grant = g
			break
		}
	}
	if grant == nil {
		return "", CodeSignature
	}
	pub := map[string]ed25519.PublicKey{}
	for _, k := range root.Keys {
		pub[string(k.KeyId)] = k.Ed25519
	}
	msg := manifest.SigningInput(env.PayloadType, env.Payload)
	listed := func(list []string, id string) bool { return slices.Contains(list, id) }
	var offline, panel bool
	tried := map[string]bool{}
	for _, s := range env.Signatures {
		id := string(s.KeyId)
		key, known := pub[id]
		if !known || tried[id] || len(s.Sig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize {
			continue
		}
		granted := false
		for _, k := range grant.KeyIds {
			if bytes.Equal(k, s.KeyId) {
				granted = true
			}
		}
		if !granted {
			continue
		}
		tried[id] = true
		if !ed25519.Verify(key, msg, s.Sig) {
			continue
		}
		hexID := hex.EncodeToString(s.KeyId)
		switch {
		case listed(keys.Panel, hexID):
			panel = true
		case listed(keys.Offline, hexID):
			offline = true
		}
	}
	switch {
	case offline:
		return signerOffline, ""
	case panel:
		return signerPanel, ""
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
			newer := false
			if isDataKind(in.m.Kind) {
				// Only the newest row of a data kind is ever sent to its importer: for geoip and dnsroot the panel's own Publish makes the
				// row that is active and the file's row stays staged under it, so an older file that comes again must not reach Publish,
				// which would re-sign its content as the newest version (O3b-r2-4).
				// A failed row does not count: it is no version in use. Item 4 and item 7 make such a row (a lost directory) and the file is
				// the only way back, and a data row staged and never imported must not give way to a newer row that failed (O3b-r3-5).
				rows, err := tx.BundlesOfKind(kn, listLimit)
				if err != nil {
					return blink(err) // a read says nothing about the file
				}
				for _, b := range rows { // newest first
					if b.State == "failed" {
						continue
					}
					newer = b.Version > version
					break
				}
			}
			if existing.State == "staged" && isDataKind(in.m.Kind) && !newer {
				// A data kind is staged for the length of the importer's run: a row still staged is one whose importer never answered (the
				// worker stopped between the commit and the import). The file goes to the importer again, which answers Activated for
				// what it already holds (6.4), and not out of the inbox as "unchanged" with its content applied nowhere (6.2 item 5).
				out.staged = true
				return nil
			}
			if existing.State != "failed" || existing.ErrorCode != string(CodeFilesMissing) {
				return nil // the same file again: nothing changes
			}
			if err := place(); err != nil {
				return err
			}
			// The directory is put back either way; an older data file is not sent to the importer (see above).
			out.moved, out.staged = true, !newer
			_, err := tx.BundleSetState(existing.ID, "staged", nil, "")
			return err
		case errors.Is(err, store.ErrNotFound):
		default:
			return blink(err) // a read says nothing about the file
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

// seenLimit is how many of the newest rows of a kind highestSeen reads to find a file's own hash.
const seenLimit = 64

// highestSeen is highestOf, and says too whether one of the newest rows of the kind has this archive hash (the same bytes were imported
// before) and which version that row has.
func (e *Engine) highestSeen(ctx context.Context, k Kind, archive []byte) (highest, own uint64, seen bool, err error) {
	err = e.db.Do(ctx, func(tx Tx) error {
		rows, err := tx.BundlesOfKind(KindName(k), seenLimit)
		if err != nil {
			return err
		}
		highest, own, seen = 0, 0, false
		for i, b := range rows {
			if i == 0 && b.Version > 0 {
				highest = uint64(b.Version)
			}
			if bytes.Equal(b.SHA256, archive) {
				seen, own = true, uint64(b.Version)
			}
		}
		return nil
	})
	return highest, own, seen, err
}

// isDataKind says the kind goes to its importer at once (the filters, services, geoip and dnsroot rows of 6.1).
func isDataKind(k Kind) bool {
	c, ok := ClassOfKind(k)
	if !ok {
		return false
	}
	spec, _ := specOf(c)
	return spec.Data
}

const (
	// tagRunes is the length the tag column holds (migration 0117: char_length(tag) <= 64).
	tagRunes = 64
	// lastUnix is 9999-12-31, the last date the panel stores for a manifest's dates: far inside what timestamptz holds, and far beyond any
	// date a builder writes.
	lastUnix = int64(253402300799)
)

// rowFits says the manifest's own fields can be stored: a signed file whose tag or dates the table refuses would otherwise fail at the
// insert on every pass.
func rowFits(m *Manifest) bool {
	switch {
	case m.Version == 0 || m.Version > math.MaxInt64 || m.MinVersion > math.MaxInt64:
		return false
	case !utf8.ValidString(m.Tag) || utf8.RuneCountInString(m.Tag) > tagRunes || strings.IndexFunc(m.Tag, unicode.IsControl) >= 0:
		return false
	case m.CreatedAt < 0 || m.CreatedAt > lastUnix || m.ExpiresAt < 0 || m.ExpiresAt > lastUnix:
		return false
	}
	return true
}
