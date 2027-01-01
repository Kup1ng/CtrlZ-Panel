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
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/mounts"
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
	// Disk reports the free and the total bytes of the disk Dir is on. A nil one means the check is not made (a test). It is read at the
	// start of a pull, and again before the objects are fetched, so a hostile line cannot name a size the disk cannot hold.
	Disk func(dir string) (free, total uint64, err error)
	// Mounts reads the mount table that AcceptChain judges Dir by; nil is the kernel's own. A test seam.
	Mounts func() ([]byte, error)
	// save writes the state of the copy that AcceptChain starts; nil is saveState. A test seam.
	save func(dir string, st state) error
}

// freePercent is the free share of a disk, in percent.
func freePercent(free, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(free) * 100 / float64(total)
}

// maxCatalogFile is the most one monthly catalog file may hold when it is fetched: the server's own reader takes no more (a month of
// WAL lines is about 20 MiB), so a file over it is the server's fault, not something to hold in memory.
const maxCatalogFile = 256 << 20

// state is what the copy remembers between pulls (Dir/.pull-state.json).
type state struct {
	// Rcpt is the recipient hash pinned at the first pull; empty before it.
	Rcpt string `json:"rcpt"`
	// FirstSeen maps an object's path to the time this machine first held it.
	FirstSeen map[string]string `json:"first_seen"`
	// LineTime maps an object's path to the time its line carried when the object was first taken. Age runs from this value and
	// never from a later line: a server that holds the signing key can write a second line for a held object with a time long ago,
	// and the aging would delete every copy at the next pull (P7A5-r1-15).
	LineTime map[string]string `json:"line_time,omitempty"`
	// AcceptedThrough is the newest line the owner vouched for with `--accept recipients`: a line up to it may carry a recipient hash
	// other than the pinned one, since the owner has looked at the change (P7A5-r1-2).
	AcceptedThrough int64 `json:"accepted_through,omitempty"`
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
	if err := finishMove(c.Dir); err != nil {
		return rep, err
	}
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		return rep, err
	}
	if c.Disk != nil {
		free, total, err := c.Disk(c.Dir)
		if err != nil {
			return rep, err
		}
		if freePercent(free, total) < MinFreePercent {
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
	chain, err := verifyFetched(stored, fetched, names, c.VerifyKeys)
	if err != nil {
		return rep, err
	}
	storedLast, _ := lastLine(stored)
	if err := checkNewObjects(chain, storedLast, st); err != nil {
		return rep, err
	}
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
			// Held already: the leftover of a pull that stopped after it moved the object and before it saved the state. Its line is
			// recorded now, from the first time it is seen, so a later line of the same name has nothing to age.
			if _, ok := st.LineTime[p]; !ok {
				if st.LineTime == nil {
					st.LineTime = map[string]string{}
				}
				st.LineTime[p] = l.Time
			}
			continue
		}
		want = append(want, p)
		if l.Size > largest {
			largest = l.Size
		}
	}
	sort.Strings(want)
	if err := c.roomFor(want, byPath); err != nil {
		return rep, err
	}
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
	if err != nil {
		return rep, err
	}
	m, err := ageRetired(c.Dir, now)
	rep.Deleted += m
	if err != nil {
		return rep, err
	}
	if pruneState(c.Dir, chain.Lines, st) > 0 {
		return rep, saveState(c.Dir, st)
	}
	return rep, nil
}

// verifyFetched judges the catalog the server sent: each stored file is a prefix of the fetched one, every line links and is signed,
// and the whole chain continues the stored one. A stored file the server no longer sends is the server's own aging, which is why the
// prefix test alone does not do: a thief who deleted the old files and wrote a new chain under a later name would pass it, so the
// chain must hold the stored last line, or begin with the line that follows it (9.5 step 1, P7A5-r1-3).
func verifyFetched(stored, fetched map[string][]byte, names []string, keys []ed25519.PublicKey) (*catalog.Chain, error) {
	if err := checkExtension(stored, fetched, names); err != nil {
		return nil, err
	}
	files := make([][]byte, len(names))
	for i, n := range names {
		files[i] = fetched[n]
	}
	chain, err := catalog.Verify(files, keys, nil)
	if err != nil {
		return nil, err
	}
	n, h := lastLine(stored)
	if n == 0 {
		return chain, nil
	}
	for i, l := range chain.Lines {
		if l.N == n {
			if chain.Hashes[i] != h {
				return nil, ErrNotPrefix
			}
			return chain, nil
		}
	}
	if first := chain.Lines[0]; first.N == n+1 && first.Prev == h {
		return chain, nil
	}
	return nil, ErrNotPrefix
}

// checkNewObjects refuses a new line that names an object path an earlier line of the chain already named, or one already held and
// recorded in the state. Object names are unique, so such a line is never the host's; it is a server that holds the key re-cataloguing
// held objects (with an old time, to have them aged out, P7A5-r1-15).
func checkNewObjects(chain *catalog.Chain, storedLast int64, st state) error {
	first := map[string]int64{}
	for _, l := range chain.Lines {
		if !l.Kind.HasObject() {
			continue
		}
		p := catalog.ObjectPath(l)
		if l.N > storedLast {
			if _, dup := first[p]; dup {
				return fmt.Errorf("%w (line %d: its object has a line already)", ErrObject, l.N)
			}
			if _, held := st.LineTime[p]; held {
				return fmt.Errorf("%w (line %d: its object is held already)", ErrObject, l.N)
			}
		}
		if _, ok := first[p]; !ok {
			first[p] = l.N
		}
	}
	return nil
}

// roomFor refuses a fetch of objects that the disk, measured now, cannot hold, or a disk that fell under MinFreePercent since the start of
// the pull. The 20 percent rule stops a pull from starting (9.5 step 5); this keeps a size that is not the disk's from being believed. The sizes come from
// signed lines, which a server that holds the key chooses freely.
func (c Config) roomFor(want []string, byPath map[string]catalog.Line) error {
	if c.Disk == nil {
		return nil
	}
	free, total, err := c.Disk(c.Dir)
	if err != nil {
		return err
	}
	var need uint64
	for _, p := range want {
		if sz := byPath[p].Size; sz > 0 {
			need += uint64(sz)
		}
	}
	floor := uint64(float64(total) * MinFreePercent / 100)
	if free < floor || need > free {
		return ErrDisk
	}
	return nil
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
		if l.N > storedLast && l.N > st.AcceptedThrough && l.Kind.HasObject() && l.Rcpt != st.Rcpt {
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
	if st.LineTime == nil {
		st.LineTime = map[string]string{}
	}
	st.LineTime[rel] = l.Time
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
		b, err := readCapped(filepath.Join(dir, e.Name()))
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

// readCapped reads a fetched file whole, but not past maxCatalogFile.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCatalogFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxCatalogFile {
		return nil, fmt.Errorf("pull: %s is over %d MiB", filepath.Base(path), maxCatalogFile>>20)
	}
	return b, nil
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

// lastLine is the number and the hash of the newest stored line, or zero.
func lastLine(stored map[string][]byte) (int64, string) {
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
		text := b[bytes.LastIndexByte(b, '\n')+1:]
		if l, err := catalog.ParseLine(text); err == nil {
			return l.N, catalog.Hash(text)
		}
	}
	return 0, ""
}

// requiredObjects are the object lines the server's own retention still holds (so a pull that cannot find one is a fault) and that
// this machine's age rule has not passed yet.
func requiredObjects(lines []catalog.Line, st state, now time.Time) []catalog.Line {
	gone := map[string]bool{}
	// Which of the server's objects are still there is not known here, and counting every base asks for no more than the server keeps.
	// (backup.Plan leaves out its floor of two bases here: a server of an earlier release has no such floor.)
	for _, l := range backup.Plan(lines, now, nil).Delete {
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
// object line and vouches for every line up to the newest one, so the lines archived under the old hash before the change (they are
// in the part not pulled yet) no longer stop the pull. It touches no stored object and stores no catalog.
func AcceptRecipients(ctx context.Context, c Config) error {
	if err := finishMove(c.Dir); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		return err
	}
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
	chain, err := verifyFetched(stored, fetched, names, c.VerifyKeys)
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
	last, _, _ := chain.Last()
	st.AcceptedThrough = last.N
	return saveState(c.Dir, st)
}

// AcceptChain is `pull --accept chain --verify-key FILE`: the server's catalog is fetched and must verify under the owner's keys, then
// the copy moves to Dir.<n>, where objects only age (retired.go), and an empty one starts. It touches no stored object. The recipients pinned
// in the old copy stay pinned in the new one: a new chain is what follows a break-in, and this pin is the one check of recipients.txt that the
// server cannot write, so the next pull stops if the new backups are encrypted to others (`--accept recipients` takes them). It returns the
// name the old copy now has, also with an error that came after the move.
//
// The new copy is made whole beside the old one, state and all, before the old one moves. Dir therefore never exists without its pin: a full
// disk fails while nothing has moved, and a stop between the two renames leaves no Dir, which the next run completes (finishMove).
func AcceptChain(ctx context.Context, c Config) (string, error) {
	// A trailing slash would make Dir.<n> a directory inside Dir.
	c.Dir = filepath.Clean(c.Dir)
	if err := finishMove(c.Dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(c.Dir, 0o750); err != nil {
		return "", err
	}
	if err := c.movable(); err != nil {
		return "", err
	}
	old, err := loadState(c.Dir)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(c.Dir, ".incoming-")
	if err != nil {
		return "", err
	}
	err = func() error {
		defer os.RemoveAll(tmp)
		if err := c.Remote.FetchCatalog(ctx, tmp); err != nil {
			return err
		}
		fetched, names, err := readFetched(tmp)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return catalog.ErrEmpty
		}
		files := make([][]byte, len(names))
		for i, n := range names {
			files[i] = fetched[n]
		}
		_, err = catalog.Verify(files, c.VerifyKeys, nil)
		return err
	}()
	if err != nil {
		return "", err
	}
	for n := 1; n < 1000; n++ {
		to := fmt.Sprintf("%s.%d", c.Dir, n)
		if _, err := os.Lstat(to); errors.Is(err, fs.ErrNotExist) {
			return c.moveAside(to, state{Rcpt: old.Rcpt})
		}
	}
	return "", errors.New("pull: too many earlier copies")
}

// nextCopy is where the copy that takes Dir's place is made.
func nextCopy(dir string) string { return dir + ".accept-new" }

// moveAside puts a new copy that holds st in the place of Dir, which becomes to. It returns to once Dir has moved.
func (c Config) moveAside(to string, st state) (string, error) {
	next := nextCopy(c.Dir)
	// Whatever an earlier run that failed left there was never in use.
	if err := os.RemoveAll(next); err != nil {
		return "", err
	}
	if err := os.MkdirAll(next, 0o750); err != nil {
		return "", err
	}
	save := c.save
	if save == nil {
		save = saveState
	}
	if err := save(next, st); err != nil {
		return "", err
	}
	syncDir(next)
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	if err := backup.MarkSetAside(c.Dir, now()); err != nil {
		return "", err
	}
	if err := os.Rename(c.Dir, to); err != nil {
		return "", err
	}
	syncDir(filepath.Dir(c.Dir))
	if err := os.Rename(next, c.Dir); err != nil {
		return to, err
	}
	syncDir(filepath.Dir(c.Dir))
	return to, nil
}

// finishMove completes a moveAside that stopped between its renames. It runs before anything makes Dir: an empty one would pin the recipients of
// whatever the server names next.
func finishMove(dir string) error {
	dir = filepath.Clean(dir)
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(nextCopy(dir), dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// movable refuses a copy that cannot be renamed as a whole, before anything is fetched.
func (c Config) movable() error {
	info, err := os.Lstat(c.Dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		// Renaming a link would move the link: the old copy would not age, and the new one would start on whatever disk holds the link.
		return fmt.Errorf("pull: %s is not a directory; give --dir the directory itself", c.Dir)
	}
	at, err := mounts.Point(c.Mounts, c.Dir)
	if err != nil {
		return fmt.Errorf("pull: %w, so nothing changed", err)
	}
	if at != "" {
		return fmt.Errorf("pull: %s is a mount point, so the copy cannot be moved aside, and nothing changed. Mount that disk one level up and give --dir a directory inside it", at)
	}
	return nil
}
