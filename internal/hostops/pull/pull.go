// Package pull is the off-site copy of the backups (p7-admin-ops 9.5): a second machine in Iran pulls the encrypted repository over
// SSH and never lets the server write to it, so a thief of the server cannot change or delete the copies. The package holds the
// judgement (which lines and objects to take, what makes a pull stop, what ages out); the transport is the Remote seam, which the
// real tool fills with rsync and ssh in scripts that run on that machine.
//
// A pull trusts nothing the server sends. The catalog must be a byte extension of the copy already held, every new line must link, be
// signed and name the recipient hash pinned at the first pull; an object is taken only if a line names it and its size and SHA-256
// match; a stored object is never overwritten. When anything fails, nothing is pulled further, acknowledged or deleted.
package pull

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// MinFreePercent is the free space under which a pull stops (9.5 step 5).
const MinFreePercent = 20.0

// Errors that stop a pull, each its own so the unit's failure says why.
var (
	ErrNotPrefix  = errors.New("pull: the server's catalog does not extend the copy held here")
	ErrRecipients = errors.New("pull: a line names a recipient hash other than the one pinned; check it, then `pull --accept recipients`")
	ErrDisk       = errors.New("pull: less than 20 percent of the disk is free")
	ErrObject     = errors.New("pull: an object does not match its line")
	ErrMissing    = errors.New("pull: the server lacks an object its own retention keeps")
)

// Remote is the transport. A test gives a fake over a directory; the real one is RsyncRemote.
type Remote interface {
	// FetchCatalog copies the server's catalog-*.jsonl files into dir.
	FetchCatalog(ctx context.Context, dir string) error
	// FetchObjects copies the named objects (slash paths below the repository root) into dir under the same paths, never over an
	// existing file, and none larger than largest. It deletes nothing anywhere.
	FetchObjects(ctx context.Context, rels []string, dir string, largest int64) error
	// Ack sends `ack <n> <hash>` as a command of its own.
	Ack(ctx context.Context, n int64, hash string) error
}

// Config is one pull.
type Config struct {
	// Dir is the copy: catalog files, object directories and the state file.
	Dir        string
	VerifyKeys []ed25519.PublicKey
	Remote     Remote
	Now        func() time.Time
	// FreePercent reports the free share of the disk Dir is on. A nil one means the check is not made (a test).
	FreePercent func(dir string) (float64, error)
}

// state is what the copy remembers between pulls (Dir/.pull-state.json).
type state struct {
	// Rcpt is the recipient hash pinned at the first pull; empty before it.
	Rcpt string `json:"rcpt"`
	// FirstSeen maps an object's path to the time this machine first held it.
	FirstSeen map[string]string `json:"first_seen"`
}

const stateFile = ".pull-state.json"

// Report is what a pull did.
type Report struct {
	NewLines  int
	Fetched   int
	Deleted   int
	AckedLine int64
}

var catalogNameRe = regexp.MustCompile(`^catalog-[0-9]{6}\.jsonl$`)

// Run is one pull (9.5 steps 1 to 4, and the aging of step 3).
func Run(ctx context.Context, c Config) (Report, error) {
	var rep Report
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		return rep, err
	}
	if c.FreePercent != nil {
		free, err := c.FreePercent(c.Dir)
		if err != nil {
			return rep, err
		}
		if free < MinFreePercent {
			return rep, ErrDisk
		}
	}
	st, err := loadState(c.Dir)
	if err != nil {
		return rep, err
	}
	tmp, err := os.MkdirTemp(c.Dir, ".incoming-")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmp)

	// Step 1: the catalog, to temporary names, whole lines only.
	catDir := filepath.Join(tmp, "catalog")
	if err := os.Mkdir(catDir, 0o700); err != nil {
		return rep, err
	}
	if err := c.Remote.FetchCatalog(ctx, catDir); err != nil {
		return rep, err
	}
	fetched, names, err := readFetched(catDir)
	if err != nil {
		return rep, err
	}
	stored, err := readStored(c.Dir)
	if err != nil {
		return rep, err
	}
	if err := checkExtension(stored, fetched, names); err != nil {
		return rep, err
	}
	files := make([][]byte, len(names))
	for i, n := range names {
		files[i] = fetched[n]
	}
	chain, err := catalog.Verify(files, c.VerifyKeys, nil)
	if err != nil {
		return rep, err
	}
	storedLast := lastNumber(stored)
	for _, l := range chain.Lines {
		if l.N > storedLast {
			rep.NewLines++
		}
	}
	if err := c.checkRecipients(&st, chain, storedLast); err != nil {
		return rep, err
	}

	// Step 2: the objects of the lines that the server's own retention still keeps and this machine's has not aged out.
	now := c.Now().UTC()
	required := requiredObjects(chain.Lines, st, now)
	var want []string
	var largest int64
	byPath := map[string]catalog.Line{}
	for _, l := range required {
		p := catalog.ObjectPath(l)
		byPath[p] = l
		if _, err := os.Lstat(filepath.Join(c.Dir, filepath.FromSlash(p))); err == nil {
			continue
		}
		want = append(want, p)
		if l.Size > largest {
			largest = l.Size
		}
	}
	sort.Strings(want)
	objDir := filepath.Join(tmp, "objects")
	if err := os.Mkdir(objDir, 0o700); err != nil {
		return rep, err
	}
	if len(want) > 0 {
		if err := c.Remote.FetchObjects(ctx, want, objDir, largest); err != nil {
			return rep, err
		}
	}
	for _, p := range want {
		if err := c.takeObject(objDir, p, byPath[p], &st, now); err != nil {
			return rep, err
		}
		rep.Fetched++
	}
	// The catalog files: the whole-line text, replacing the shorter prefix held before.
	for _, n := range names {
		if err := atomicWrite(filepath.Join(c.Dir, n), fetched[n]); err != nil {
			return rep, err
		}
	}
	if err := saveState(c.Dir, st); err != nil {
		return rep, err
	}

	// Step 4: every object of the catalog that was fetched is in place, so it is acknowledged.
	last, hash, _ := chain.Last()
	if err := c.Remote.Ack(ctx, last.N, hash); err != nil {
		return rep, err
	}
	rep.AckedLine = last.N

	// Aging comes after the acknowledgement: deleting a copy is never what an unfinished pull does.
	n, err := c.age(chain.Lines, st, now)
	rep.Deleted = n
	return rep, err
}

func (c Config) checkRecipients(st *state, chain *catalog.Chain, storedLast int64) error {
	var newest string
	for i := len(chain.Lines) - 1; i >= 0; i-- {
		if chain.Lines[i].Kind.HasObject() {
			newest = chain.Lines[i].Rcpt
			break
		}
	}
	if newest == "" {
		return nil
	}
	if st.Rcpt == "" {
		// The first pull pins what the server's newest object line names.
		st.Rcpt = newest
		return nil
	}
	for _, l := range chain.Lines {
		if l.N > storedLast && l.Kind.HasObject() && l.Rcpt != st.Rcpt {
			return ErrRecipients
		}
	}
	return nil
}

// takeObject checks a fetched file against its line and moves it into place. A name that is not a regular file, a size or a hash that
// differs, or a file that is already held is refused; the held one is never replaced.
func (c Config) takeObject(objDir, rel string, l catalog.Line, st *state, now time.Time) error {
	src := filepath.Join(objDir, filepath.FromSlash(rel))
	fi, err := os.Lstat(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w (line %d)", ErrMissing, l.N)
		}
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() != l.Size {
		return fmt.Errorf("%w (line %d: type or size)", ErrObject, l.N)
	}
	h, err := hashFile(src)
	if err != nil {
		return err
	}
	if h != l.SHA256 {
		return fmt.Errorf("%w (line %d: hash)", ErrObject, l.N)
	}
	dst := filepath.Join(c.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%w (line %d: a copy is held already)", ErrObject, l.N)
	}
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if st.FirstSeen == nil {
		st.FirstSeen = map[string]string{}
	}
	st.FirstSeen[rel] = now.Format(catalog.TimeLayout)
	return nil
}

// readFetched reads the files the server sent, cut to whole lines. Names that are not catalog files are ignored (the transport asks
// for catalog-*.jsonl only, and a name outside the grammar is the server's noise, not ours to keep).
func readFetched(dir string) (map[string][]byte, []string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	out := map[string][]byte{}
	var names []string
	for _, e := range ents {
		if !catalogNameRe.MatchString(e.Name()) {
			continue
		}
		if !e.Type().IsRegular() {
			return nil, nil, fmt.Errorf("pull: %s is not a regular file", e.Name())
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			b = b[:i+1]
		} else {
			b = nil
		}
		out[e.Name()] = b
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return out, names, nil
}

func readStored(dir string) (map[string][]byte, error) {
	names, err := catalog.ListFiles(dir)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		out[n] = b
	}
	return out, nil
}

// checkExtension demands that each stored file be a byte prefix of the fetched file of its name, and that a stored file the server
// stopped sending be one from before the oldest it still sends (the server's retention removes the oldest first).
func checkExtension(stored, fetched map[string][]byte, fetchedNames []string) error {
	if len(fetchedNames) == 0 {
		return catalog.ErrEmpty
	}
	oldest := fetchedNames[0]
	for n, s := range stored {
		f, ok := fetched[n]
		if !ok {
			if n >= oldest {
				return ErrNotPrefix
			}
			continue
		}
		if !catalog.IsPrefix(s, f) {
			return ErrNotPrefix
		}
	}
	return nil
}

func lastNumber(stored map[string][]byte) int64 {
	var names []string
	for n := range stored {
		names = append(names, n)
	}
	sort.Strings(names)
	for i := len(names) - 1; i >= 0; i-- {
		b := bytes.TrimSuffix(stored[names[i]], []byte("\n"))
		if len(b) == 0 {
			continue
		}
		l, err := catalog.ParseLine(b[bytes.LastIndexByte(b, '\n')+1:])
		if err == nil {
			return l.N
		}
	}
	return 0
}

// requiredObjects are the object lines the server's own retention still holds (so a pull that cannot find one is a fault) and that
// this machine's age rule has not passed yet.
func requiredObjects(lines []catalog.Line, st state, now time.Time) []catalog.Line {
	gone := map[string]bool{}
	for _, l := range backup.Plan(lines, now).Delete {
		gone[catalog.ObjectPath(l)] = true
	}
	var out []catalog.Line
	for _, l := range lines {
		if !l.Kind.HasObject() || gone[catalog.ObjectPath(l)] {
			continue
		}
		if expired(l, st, now) {
			continue
		}
		out = append(out, l)
	}
	return out
}

func atomicWrite(path string, data []byte) error {
	var r [6]byte
	if _, err := rand.Read(r[:]); err != nil {
		return err
	}
	tmp := path + "." + hex.EncodeToString(r[:]) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func loadState(dir string) (state, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return state{}, nil
	}
	if err != nil {
		return state{}, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return state{}, errors.New("pull: the state file does not read")
	}
	return st, nil
}

func saveState(dir string, st state) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(dir, stateFile), append(b, '\n'))
}

// AcceptRecipients is `pull --accept recipients`: after the catalog has been fetched and verified, it pins the hash of the newest
// object line. It touches no stored object.
func AcceptRecipients(ctx context.Context, c Config) error {
	tmp, err := os.MkdirTemp(c.Dir, ".incoming-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := c.Remote.FetchCatalog(ctx, tmp); err != nil {
		return err
	}
	fetched, names, err := readFetched(tmp)
	if err != nil {
		return err
	}
	stored, err := readStored(c.Dir)
	if err != nil {
		return err
	}
	if err := checkExtension(stored, fetched, names); err != nil {
		return err
	}
	files := make([][]byte, len(names))
	for i, n := range names {
		files[i] = fetched[n]
	}
	chain, err := catalog.Verify(files, c.VerifyKeys, nil)
	if err != nil {
		return err
	}
	st, err := loadState(c.Dir)
	if err != nil {
		return err
	}
	st.Rcpt = ""
	if err := c.checkRecipients(&st, chain, 0); err != nil {
		return err
	}
	return saveState(c.Dir, st)
}

// AcceptChain is `pull --accept chain --verify-key FILE`: the copy moves to Dir.<n>, where objects only age, and an empty one starts.
// It touches no stored object, and the next pull pins what the new chain says. It returns the name the old copy now has.
func AcceptChain(dir string) (string, error) {
	for n := 1; n < 1000; n++ {
		to := fmt.Sprintf("%s.%d", dir, n)
		if _, err := os.Lstat(to); errors.Is(err, fs.ErrNotExist) {
			if err := os.Rename(dir, to); err != nil {
				return "", err
			}
			return to, os.MkdirAll(dir, 0o750)
		}
	}
	return "", errors.New("pull: too many earlier copies")
}
