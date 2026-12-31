package backup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// loadRecipients reads recipients.txt. A missing or invalid file is seal.ErrNoRecipient, which is a state to report and not a failure.
func (e *Env) loadRecipients() (*seal.Recipients, error) {
	b, err := readSmall(e.Paths.recipients(), 1<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, seal.ErrNoRecipient
		}
		return nil, err
	}
	r, err := seal.ParseRecipients(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", seal.ErrNoRecipient, err)
	}
	return r, nil
}

func (e *Env) loadSigner() (*catalog.Signer, error) {
	b, err := readSmall(e.Paths.signKey(), 4096)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInitialised
		}
		return nil, err
	}
	return catalog.ParseSigner(b)
}

// Writer is the catalog writer of this host.
func (e *Env) writer() (*catalog.Writer, error) {
	// A `backup init --new` that was stopped in the middle owns the repository and the key until it is run again (reinit.go).
	if e.ReinitOpen() {
		return nil, ErrReinitOpen
	}
	s, err := e.loadSigner()
	if err != nil {
		return nil, err
	}
	// Resolve picks the key again inside the lock: a rotation may have run between this call and the lock (rotatesign.go).
	resolve := func(tx *catalog.Tx) (*catalog.Signer, error) {
		s, _, err := e.settleSigner(tx)
		return s, err
	}
	return &catalog.Writer{Dir: e.Paths.Repo, Signer: s, Lock: e.Lock, Now: e.Now, Resolve: resolve, SyncFile: e.syncFile, WriteFile: e.writeFile}, nil
}

// sysID asks the database, and falls back to the repository's own last line: a segment that waits in the queue while the database
// is down must still be archived, and it belongs to the system the repository names.
func (e *Env) sysID(ctx context.Context, tx *catalog.Tx) (string, error) {
	rows, err := e.PG.Query(ctx, "SELECT system_identifier FROM pg_control_system()")
	if err == nil && len(rows) == 1 && len(rows[0]) == 1 && catalogSysIDOK(rows[0][0]) {
		id := rows[0][0]
		if last, _, ok := tx.Last(); ok && last.SysID != id {
			return "", catalog.ErrOtherSystem
		}
		return id, nil
	}
	if last, _, ok := tx.Last(); ok {
		return last.SysID, nil
	}
	if err == nil {
		err = errors.New("backup: the database answered no system identifier")
	}
	return "", err
}

func catalogSysIDOK(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// stagedObject is an object that is written and synced under a temporary name and does not have its own name yet. It takes it (publish)
// inside the catalog transaction that writes its line, and nowhere else. So whoever holds the catalog lock sees no object whose line is
// still to come, and that is what lets a verify that runs beside a writer tell an object in flight from one that no line names (verify.go).
type stagedObject struct {
	seal.Result
	tmp, final string
	published  bool
}

// publish gives the object its name (9.4). A file already at that name is replaced: an object without a line is never adopted, and one
// with a line is not rewritten (the caller checked). The caller holds the catalog lock, appends the line next, and only then removes the
// plain copy.
func (o *stagedObject) publish() error {
	if err := os.Rename(o.tmp, o.final); err != nil {
		return err
	}
	o.published = true
	syncDir(filepath.Dir(o.final))
	return nil
}

// discard removes an object that was never published, so a caller can defer it on every path.
func (o *stagedObject) discard() {
	if !o.published {
		_ = os.Remove(o.tmp)
	}
}

// stageObject writes zstd+age of src beside repo/<rel>: a temporary name in the final directory, then fsync (9.4).
func (e *Env) stageObject(rel string, src io.Reader, rc *seal.Recipients) (*stagedObject, error) {
	return e.stageStream(rel, rc, func(w io.Writer) error {
		_, err := io.Copy(w, src)
		return err
	})
}

// stageStream is stageObject for a producer that writes the plain bytes itself (the tar of a base), in the caller's goroutine.
func (e *Env) stageStream(rel string, rc *seal.Recipients, produce func(io.Writer) error) (*stagedObject, error) {
	final := filepath.Join(e.Paths.Repo, filepath.FromSlash(rel))
	dir := filepath.Dir(final)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(final)+"."+hex.EncodeToString(rnd[:])+".tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	sw, err := seal.NewWriter(f, rc)
	if err != nil {
		return nil, err
	}
	perr := produce(sw)
	res, cerr := sw.Close()
	if err := errors.Join(perr, cerr); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	ok = true
	return &stagedObject{Result: res, tmp: tmp, final: final}, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// TempMinAge is how old a temporary object must be before a run that does not own its directory removes it. A `wal` run holds no
// host lock, so a base run, a `secrets` run and another `wal` run may be writing their own temporary file in the directory it
// cleans. A file that is being written has a modification time of a few seconds ago (the compressor and age write all the time), so
// an hour is far from any live one, and a file a killed run left is gone at the next run after it (P7A5-r2-1).
const TempMinAge = time.Hour

// CleanTemp removes the temporary objects a killed run left (a name that starts with a dot and ends in .tmp) from the named
// directories of the repository, those older than minAge. A command that holds the host lock passes 0 for the kinds only the host lock
// writes (base and clickhouse); anything a run without the lock may write (secrets, wal) is cleaned with TempMinAge. It never touches
// an object or a catalog file. The caller gives the time (the injected clock), so no age is judged by a second reading of the machine's clock.
func CleanTemp(root string, now time.Time, minAge time.Duration, dirs ...string) error {
	cutoff := now.Add(-minAge)
	old := func(e os.DirEntry) bool {
		if minAge <= 0 {
			return true
		}
		fi, err := e.Info()
		return err == nil && fi.ModTime().Before(cutoff)
	}
	for _, d := range dirs {
		base := filepath.Join(root, d)
		ents, err := os.ReadDir(base)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		for _, ent := range ents {
			p := filepath.Join(base, ent.Name())
			if ent.IsDir() {
				sub, err := os.ReadDir(p)
				if err != nil {
					return err
				}
				for _, s := range sub {
					if isTemp(s.Name()) && old(s) {
						_ = os.Remove(filepath.Join(p, s.Name()))
					}
				}
				continue
			}
			if isTemp(ent.Name()) && old(ent) {
				_ = os.Remove(p)
			}
		}
	}
	return nil
}

func isTemp(name string) bool { return strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".tmp") }

// errOverCap marks a file over the cap of readSmall, so a caller that treats a bad file as absent can tell it from a failed read.
var errOverCap = errors.New("over the size cap")

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("backup: %s is over %d bytes: %w", filepath.Base(path), max, errOverCap)
	}
	return b, nil
}

// setName is `<kind>-<UTC time>-<n>.zst.age` (9.4). n counts the objects of the kind made at that second so a run twice in a second
// does not make one name twice.
func setName(kind catalog.Kind, t time.Time, n int) string {
	return fmt.Sprintf("%s-%s-%d.zst.age", kind, t.UTC().Format("20060102T150405Z"), n)
}

// LocalKeys are the verify keys of this host's own catalog key, for the nightly self-check. It finds corruption and a torn catalog; it
// cannot find a compromise, which needs the owner's offline copy of verify.pub (`backup verify --verify-key`, 9.4).
func (e *Env) LocalKeys() ([]ed25519.PublicKey, error) {
	s, err := e.loadSigner()
	if err != nil {
		return nil, err
	}
	// After a rotation the chain starts under an older half: this host's verify.pub (rotatesign.go) keeps every half it signed with.
	keys, ok, err := e.localVerifyKeys()
	if err != nil {
		return nil, err
	}
	if !ok {
		return []ed25519.PublicKey{s.Public()}, nil
	}
	for _, k := range keys {
		if k.Equal(s.Public()) {
			return keys, nil
		}
	}
	return append(keys, s.Public()), nil
}
