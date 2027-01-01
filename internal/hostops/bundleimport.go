package hostops

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The host half of the import of p6-ops 6.2 item 1: `ctrlz-host bundle verify FILE` and `bundle import FILE`, and the seam that step 6 of
// the install calls (InstallEnv.ImportBundle). The worker does the rest (6.2 items 2 to 5) and stays the authority: it reads the file again
// from the inbox with the same ReadArchive, and refuses a name that is not the hash of the bytes. What this half adds is that the operator
// hears at once, with a reason, about a file the worker would refuse, and that a file reaches the inbox the way the worker wants it.
//
// The inbox is the one place where root writes into a directory that a container user (the worker, 65532) controls. So nothing here
// follows a link there, nothing is read back from it, and root's handle is the only thing that ever acts on the file before the worker may
// see it (fchown, then rename).

// BundleInboxUID is the owner the inbox file is handed to: the uid and gid of the worker (3.3: /srv/ctrlz/inbox is 65532).
const BundleInboxUID = serviceUID

// BundleChownFunc hands an open file to a user. It acts on the handle, never on a name.
type BundleChownFunc func(f *os.File, uid, gid int) error

// BundleImportConfig is what the import reads. The zero value of every seam is the real host.
type BundleImportConfig struct {
	// TrustDir is /etc/ctrlz/trust: root.json and versions.json.
	TrustDir string
	// InboxDir is /srv/ctrlz/inbox.
	InboxDir string
	// Now is the clock of the freshness check; nil is the application clock.
	Now func() time.Time
	// Space is the free and the total bytes of the filesystem of a path, as a non-root writer sees them (Bavail); nil is DiskUsage.
	// A field so that a test can fill a disk.
	Space func(path string) (free, total uint64, err error)
	// ChownFile hands the file to the worker. It acts on the open handle (fchown) and never on a name the worker could have swapped for
	// a link. A test that does not run as root gives its own.
	ChownFile BundleChownFunc
	// Owner gives a file's owner, as DoctorEnv.Owner does; nil is the kernel's. A test is not root and gives its own.
	Owner func(path string, fi os.FileInfo) (uid, gid int, ok bool)
	// lstat reads the inbox for the rule of `bundle import`; nil is os.Lstat. It is for a test on a system that keeps no directory modes.
	lstat func(path string) (os.FileInfo, error)
	// betweenPasses runs after the check and before the copy. It is for a test that changes the source there; the real host leaves it nil.
	betweenPasses func()
}

// BundleInfo is what a verified file says about itself. It holds no file byte, only what the signed manifest names and key ids, which
// are public.
type BundleInfo struct {
	Kind      string
	Version   uint64
	CreatedAt int64
	Tag       string
	Files     int
	Size      int64
	SHA256    string
	// KeyIDs are the keys of the root whose signature on the manifest verified, in the order the envelope lists them.
	KeyIDs []string
}

// BundleImported is the result of a copy into the inbox: what the file is and the name the worker will find it under.
type BundleImported struct {
	BundleInfo
	Name string
}

// BundleKindRefusedError is a kind the host does not import (6.2 item 2): `panel` is taken by the host tool itself, and `certs` and
// `images` are reserved. It is returned before any byte is copied.
type BundleKindRefusedError struct{ Kind string }

func (e *BundleKindRefusedError) Error() string {
	if e.Kind == "panel" {
		return "a panel bundle is not imported: `ctrlz-host install` and `ctrlz upgrade` take it"
	}
	return fmt.Sprintf("the bundle kind %q is reserved and is not imported", e.Kind)
}

// errBundleKindRefused stops ReadArchive from reading on after the manifest of a kind that is refused; the caller then knows the file is
// genuine and says why it is not taken.
var errBundleKindRefused = errors.New("hostops: bundle kind refused on import")

// bundleImportRefused is the three kinds of 6.2 item 2.
func bundleImportRefused(k signv1.Kind) bool {
	switch k {
	case signv1.Kind_KIND_PANEL, signv1.Kind_KIND_CERTS, signv1.Kind_KIND_IMAGES:
		return true
	}
	return false
}

func bundleKindName(k signv1.Kind) string {
	return strings.ToLower(strings.TrimPrefix(k.String(), "KIND_"))
}

type bundleDiscard struct{}

func (bundleDiscard) Write(p []byte) (int, error) { return len(p), nil }
func (bundleDiscard) Close() error                { return nil }

// bundleCtxReader ends a read of a large file when the context ends, so an interrupted command does not keep reading gigabytes.
type bundleCtxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c bundleCtxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// bundleOpenSource opens the file the operator names. It may be a link (the operator chose it, and its bytes are verified), but not a
// FIFO or a device: a FIFO would hang the open or the read, and neither is a file.
//
// The open goes through an os.Root of the directory that holds the resolved file, not through os.OpenFile: the capability ban lets
// os.OpenFile open an existing file only for a directory that lists a reason, and a flag it cannot read as os.O_* constants is refused,
// while O_NONBLOCK is not an os constant. The link is resolved first, so Root sees a real name; a link swapped in after that is
// followed only while it stays inside the directory (the Root refuses one that leaves it), and the bytes are verified and hashed from
// the one handle either way.
func bundleOpenSource(file string) (*os.File, int64, error) {
	real, err := filepath.EvalSymlinks(file)
	if err != nil {
		return nil, 0, errors.New("the bundle file is not readable")
	}
	dir, err := os.OpenRoot(filepath.Dir(real))
	if err != nil {
		return nil, 0, errors.New("the bundle file is not readable")
	}
	defer dir.Close()
	f, err := dir.OpenFile(filepath.Base(real), os.O_RDONLY|bundleImpNonBlock, 0)
	if err != nil {
		return nil, 0, errors.New("the bundle file is not readable")
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, errors.New("the bundle file is not a regular file")
	}
	return f, fi.Size(), nil
}

// verifyPass reads src once through ReadArchive against the installed root, and hashes every byte it reads. forImport makes a refused
// kind end the read at its manifest, so a panel bundle of gigabytes is not read to the end only to be refused.
func (c BundleImportConfig) verifyPass(ctx context.Context, src io.Reader, forImport bool) (*BundleInfo, error) {
	root, err := trust.ReadRootFile(filepath.Join(c.TrustDir, trust.RootFile))
	if err != nil {
		return nil, errors.New("the root of trust cannot be read: is this host installed?")
	}
	vers, err := trust.ReadVersions(c.TrustDir)
	if err != nil {
		return nil, errors.New("versions.json cannot be read")
	}
	now := appclock.Now
	if c.Now != nil {
		now = c.Now
	}
	var kind signv1.Kind
	// The anti-rollback floor the host itself holds (3.3). The worker holds the rest, the highest version of each kind in its own rows,
	// and applies it again when it reads the file.
	highest := func(k signv1.Kind) uint64 {
		kind = k
		switch k {
		case signv1.Kind_KIND_NODE:
			return vers.Node
		case signv1.Kind_KIND_OS_DEBS:
			return vers.OSDebs
		}
		return 0
	}
	var first *capture
	refused := false
	open := func(name string, _ uint64) (io.WriteCloser, error) {
		if forImport && bundleImportRefused(kind) {
			refused = true
			return nil, errBundleKindRefused
		}
		if name == manifest.ArchiveManifestName {
			first = &capture{}
			return first, nil
		}
		return bundleDiscard{}, nil
	}
	sum := sha256.New()
	tee := io.TeeReader(bundleCtxReader{ctx: ctx, r: src}, sum)
	m, err := manifest.ReadArchive(tee, root, signv1.Kind_KIND_UNSPECIFIED, now().Unix(), highest, open)
	if err != nil {
		if refused {
			return nil, &BundleKindRefusedError{Kind: bundleKindName(kind)}
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, errors.New(bundleClassify(err))
	}
	// ReadArchive has read to the end of the file; this only keeps the hash whole if a reader ever stops short of it.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return nil, err
	}
	info := &BundleInfo{
		Kind: bundleKindName(m.Kind), Version: m.Version, CreatedAt: m.CreatedAt, Tag: m.Tag, Files: len(m.Files),
		SHA256: hex.EncodeToString(sum.Sum(nil)),
	}
	if first != nil {
		info.KeyIDs = bundleSigners(first.buf.Bytes(), root)
	}
	if bundleImportRefused(m.Kind) && forImport {
		return nil, &BundleKindRefusedError{Kind: info.Kind}
	}
	return info, nil
}

// bundleSigners lists the ids of the root's keys that signed the manifest, by verifying each signature. A signature of a key the root
// does not list says nothing and is left out.
func bundleSigners(raw []byte, root *signv1.Root) []string {
	env, err := trust.DecodeManifestEnvelope(raw)
	if err != nil {
		return nil
	}
	pub := map[string]ed25519.PublicKey{}
	for _, k := range root.Keys {
		pub[string(k.KeyId)] = k.Ed25519
	}
	msg := manifest.SigningInput(env.PayloadType, env.Payload)
	var out []string
	seen := map[string]bool{}
	for _, s := range env.Signatures {
		key, ok := pub[string(s.KeyId)]
		if !ok || seen[string(s.KeyId)] || len(key) != ed25519.PublicKeySize || len(s.Sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(key, msg, s.Sig) {
			seen[string(s.KeyId)] = true
			out = append(out, hex.EncodeToString(s.KeyId))
		}
	}
	return out
}

// bundleClassify gives the reason for a refusal in fixed words: it names the kind of failure and no byte of a file that may be hostile.
func bundleClassify(err error) string {
	switch {
	case errors.Is(err, manifest.ErrBadArchive), errors.Is(err, manifest.ErrArchiveOrder), errors.Is(err, manifest.ErrArchiveMissing),
		errors.Is(err, manifest.ErrArchiveTrailing), errors.Is(err, manifest.ErrNotRegular), errors.Is(err, manifest.ErrNotListed),
		errors.Is(err, manifest.ErrSizeMismatch), errors.Is(err, manifest.ErrBadPath):
		return "the file is not a bundle archive, or it is damaged"
	case errors.Is(err, manifest.ErrHashMismatch):
		return "a file inside the bundle does not match its manifest"
	case errors.Is(err, manifest.ErrTooLarge):
		return "the manifest is too large"
	case errors.Is(err, manifest.ErrFuture):
		return "the bundle is dated ahead of this host's clock: check the clock"
	case errors.Is(err, manifest.ErrManifestExpired):
		return "the bundle has expired"
	case errors.Is(err, manifest.ErrRollback):
		return "the bundle is older than the version this host already holds"
	}
	return "the signature, the dates or the version do not pass"
}

// Verify is `bundle verify FILE`: it reads the file and the trust directory and changes nothing. A panel bundle verifies (the answer says
// its kind); it is `Import` that refuses it.
func (c BundleImportConfig) Verify(ctx context.Context, file string) (*BundleInfo, error) {
	src, size, err := bundleOpenSource(file)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	info, err := c.verifyPass(ctx, src, false)
	if err != nil {
		return nil, err
	}
	info.Size = size
	return info, nil
}

// Import is `bundle import FILE`. The caller holds the host lock. It verifies the file, refuses a kind the host does not import and an
// inbox the worker cannot empty (inboxFault) before any byte is copied, then copies it into the inbox:
//
//	<uuid>.part, created O_EXCL|O_NOFOLLOW through one os.Root of the inbox -> bytes and their hash -> fsync -> fchown 65532:65532
//	-> rename to <sha256>.ctrlz
//
// The file is read twice from the operator's own handle and the two hashes must agree, so a source that changes between the check and
// the copy is not imported. Nothing is read back from the inbox. On any failure the .part is removed.
func (c BundleImportConfig) Import(ctx context.Context, file string) (*BundleImported, error) {
	return c.copyIn(ctx, file, true)
}

// inboxFault says why the worker could not remove a file from the inbox, or "" when it can. It is doctor's row `service directories` for
// this one directory, by the same function: owned by 65532, mode 0700.
func (c BundleImportConfig) inboxFault() string {
	lstat, owner := c.lstat, c.Owner
	if lstat == nil {
		lstat = os.Lstat
	}
	if owner == nil {
		owner = func(_ string, fi os.FileInfo) (int, int, bool) { return ownerOf(fi) }
	}
	why, ok := ownedAs(lstat, owner, c.InboxDir, serviceUID, serviceUID, true, inboxMode, true)
	if ok {
		return ""
	}
	return why
}

// copyIn is the import itself, for the command and for InstallSeam. needOwnInbox is the one rule in which the two differ.
func (c BundleImportConfig) copyIn(ctx context.Context, file string, needOwnInbox bool) (*BundleImported, error) {
	src, size, err := bundleOpenSource(file)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	info, err := c.verifyPass(ctx, src, true)
	if err != nil {
		return nil, err
	}
	info.Size = size
	if c.betweenPasses != nil {
		c.betweenPasses()
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, errors.New("the bundle file cannot be read twice")
	}
	// The inbox must be the directory itself: a link at its name would make root write wherever the link points.
	if fi, err := os.Lstat(c.InboxDir); err != nil || !fi.IsDir() {
		return nil, errors.New("the inbox is not a directory: is this host installed?")
	}
	// The worker reads a file from an inbox it cannot write and then cannot remove it: it takes the same file on every pass, and every
	// later one waits behind it, while the command has said the import went well.
	if needOwnInbox {
		if why := c.inboxFault(); why != "" {
			return nil, fmt.Errorf("the inbox is not owned by %d with mode %04o, so the worker could not remove the file and every later one "+
				"would wait behind it: nothing was copied (%s)", serviceUID, uint32(inboxMode), why)
		}
	}
	in, err := os.OpenRoot(c.InboxDir)
	if err != nil {
		return nil, errors.New("the inbox cannot be opened")
	}
	defer in.Close()
	if !c.roomFor(size) {
		return nil, errors.New("not enough free space for this bundle: nothing was copied")
	}
	part := uuid.NewString() + ".part"
	f, err := in.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL|bundleImpNoFollow, 0o600)
	if err != nil {
		return nil, errors.New("a file cannot be made in the inbox")
	}
	fail := func(e error) (*BundleImported, error) {
		_ = f.Close()
		_ = in.Remove(part)
		return nil, e
	}
	sum := sha256.New()
	// One byte more than the first pass saw: a file that grew is not the file that was verified.
	n, err := io.Copy(io.MultiWriter(f, sum), bundleCtxReader{ctx: ctx, r: io.LimitReader(src, size+1)})
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return fail(cerr)
		}
		return fail(errors.New("the file could not be written to the inbox: is there room?"))
	}
	if n != size || hex.EncodeToString(sum.Sum(nil)) != info.SHA256 {
		return fail(errors.New("the bundle file changed while it was read: nothing was imported"))
	}
	if err := f.Sync(); err != nil {
		return fail(errors.New("the file could not be flushed to disk"))
	}
	chown := c.ChownFile
	if chown == nil {
		chown = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
	}
	// Before the rename: the worker ignores a .part, so it never meets a file it cannot read.
	if err := chown(f, BundleInboxUID, BundleInboxUID); err != nil {
		return fail(errors.New("the file could not be handed to the worker's user"))
	}
	if err := f.Close(); err != nil {
		_ = in.Remove(part)
		return nil, errors.New("the file could not be closed")
	}
	name := info.SHA256 + ".ctrlz"
	if err := in.Rename(part, name); err != nil {
		_ = in.Remove(part)
		return nil, errors.New("the file could not be moved into place in the inbox")
	}
	// Best effort: the rename survives a power loss only once the directory is on disk, and a lost file is imported again by the
	// next run. Some platforms cannot flush a directory handle.
	// The directory is opened by name, not through the Root: the keyring lint cannot type a selector Open on a Root. Only a sync runs on it.
	if d, err := os.Open(c.InboxDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return &BundleImported{BundleInfo: *info, Name: name}, nil
}

// InstallSeam is the value of InstallEnv.ImportBundle: step 6 of the install and `ctrlz upgrade` import each file of the release through
// the same code as the command, under the lock they hold. It prints nothing; the step prints the refusal or the state the worker reached.
//
// It does not ask the inbox rule of the command. An install has just made the inbox the worker's (step 4). An upgrade also runs on a host
// whose update hold (Plan.md D109) leaves the inbox root:65532 0750, and `adopt` keeps it so: the worker still reads there and takes the
// release's node bundle, without which the upgrade stops at its node phase. Refusing would stop a healthy host.
func (c BundleImportConfig) InstallSeam() func(ctx context.Context, file string) error {
	return func(ctx context.Context, file string) error {
		_, err := c.copyIn(ctx, file, false)
		return err
	}
}

// roomFor is the rule of 6.2 item 3, asked before a byte is copied: the size of the file and 10 percent of the filesystem must be free to
// a writer that is not root. Root may write into the reserved blocks of ext4, so a root copy that only fails on ENOSPC would run on after
// Postgres, ClickHouse and the worker already fail, and a file that fits there stays in the inbox as no_space for a day. The worker asks
// the same question again when it stages the file. An unreadable filesystem answers no.
func (c BundleImportConfig) roomFor(size int64) bool {
	space := c.Space
	if space == nil {
		space = DiskUsage
	}
	free, total, err := space(c.InboxDir)
	if err != nil || total == 0 || size < 0 {
		return false
	}
	return free >= uint64(size)+total/10
}
