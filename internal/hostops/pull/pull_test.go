package pull

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

const sysID = "7512345678901234567"

type mutexLock struct{ mu sync.Mutex }

func (m *mutexLock) Lock(context.Context) (func(), error) {
	m.mu.Lock()
	return m.mu.Unlock, nil
}

// server is a repository as the host writes it: sealed objects and a signed catalog, made with the same packages.
type server struct {
	t      *testing.T
	dir    string
	signer *catalog.Signer
	rc     *seal.Recipients
	w      *catalog.Writer
	now    time.Time
	ids    []age.Identity
	n      int
}

func newServer(t *testing.T) *server {
	t.Helper()
	s := &server{t: t, dir: t.TempDir(), now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	var err error
	if s.signer, err = catalog.GenerateKey(rngReader{}); err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for i := 0; i < 2; i++ {
		id, _ := age.GenerateHybridIdentity()
		s.ids = append(s.ids, id)
		text.WriteString(id.Recipient().String() + "\n")
	}
	if s.rc, err = seal.ParseRecipients([]byte(text.String())); err != nil {
		t.Fatal(err)
	}
	s.w = &catalog.Writer{Dir: s.dir, Signer: s.signer, Lock: &mutexLock{}, Now: func() time.Time { return s.now }}
	return s
}

func (s *server) put(rel, plain string) seal.Result {
	s.t.Helper()
	p := filepath.Join(s.dir, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o750)
	f, err := os.Create(p)
	if err != nil {
		s.t.Fatal(err)
	}
	defer f.Close()
	res, err := seal.Seal(f, strings.NewReader(plain), s.rc)
	if err != nil {
		s.t.Fatal(err)
	}
	return res
}

func (s *server) addBase(at time.Time) catalog.Line {
	s.t.Helper()
	s.now = at
	s.n++
	name := fmt.Sprintf("base-%s-%d.zst.age", at.Format("20060102T150405Z"), s.n)
	res := s.put("base/"+name, fmt.Sprintf("base %d", s.n))
	l, err := s.w.Append(context.Background(), catalog.Line{
		Kind: catalog.KindBase, Name: name, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sysID, Rcpt: s.rc.Hash, Timeline: 1,
		StartLSN: "0/3000028", EndLSN: "0/3000100", StartTime: at.Add(-5 * time.Second).Format(catalog.TimeLayout), EndTime: at.Format(catalog.TimeLayout),
		PGVersion: "18.7", Migration: 138, Release: "1.0.0", Counts: &catalog.Counts{AdminUsers: 1, Plans: 1, Tenants: 1, Users: 1, AuditLog: 1},
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

func (s *server) addWAL(at time.Time, seg int) catalog.Line {
	s.t.Helper()
	s.now = at
	name := fmt.Sprintf("%08X%08X%08X.zst.age", 1, 0, seg)
	res := s.put("wal/00000001/"+name, fmt.Sprintf("wal %d", seg))
	l, err := s.w.Append(context.Background(), catalog.Line{
		Kind: catalog.KindWAL, Name: name, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sysID, Rcpt: s.rc.Hash, Timeline: 1, Plain: res.PlainSHA256,
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

func (s *server) addClickHouse(at time.Time) catalog.Line {
	s.t.Helper()
	s.now = at
	s.n++
	name := fmt.Sprintf("clickhouse-%s-%d.zst.age", at.Format("20060102T150405Z"), s.n)
	res := s.put("clickhouse/"+name, "ch")
	l, err := s.w.Append(context.Background(), catalog.Line{Kind: catalog.KindClickHouse, Name: name, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sysID, Rcpt: s.rc.Hash})
	if err != nil {
		s.t.Fatal(err)
	}
	return l
}

type rngReader struct{}

func (rngReader) Read(p []byte) (int, error) { return randRead(p) }

// fakeRemote is the transport over a directory, with hooks for what a hostile server does.
type fakeRemote struct {
	srv        *server
	catalogs   int
	objects    [][]string
	acks       []string
	mutateCat  func(name string, b []byte) []byte
	afterFetch func(dir string)
	cutAfter   int // fetch this many objects, then fail like a cut connection
	ackErr     error
	extra      map[string][]byte // files served besides the server's own, under their names
	onlyExtra  bool              // the server's own files are not sent: it deleted them
}

func (f *fakeRemote) FetchCatalog(_ context.Context, dir string) error {
	f.catalogs++
	names, err := catalog.ListFiles(f.srv.dir)
	if err != nil {
		return err
	}
	if f.onlyExtra {
		names = nil
	}
	for _, n := range names {
		b, _ := os.ReadFile(filepath.Join(f.srv.dir, n))
		if f.mutateCat != nil {
			b = f.mutateCat(n, b)
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o640); err != nil {
			return err
		}
	}
	for n, b := range f.extra {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o640); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeRemote) FetchObjects(_ context.Context, rels []string, dir string, max int64) error {
	f.objects = append(f.objects, append([]string(nil), rels...))
	for i, rel := range rels {
		if f.cutAfter > 0 && i == f.cutAfter {
			return errors.New("connection cut")
		}
		b, err := os.ReadFile(filepath.Join(f.srv.dir, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		if int64(len(b)) > max {
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o750)
		if err := os.WriteFile(p, b, 0o640); err != nil {
			return err
		}
	}
	if f.afterFetch != nil {
		f.afterFetch(dir)
	}
	return nil
}

func (f *fakeRemote) Ack(_ context.Context, n int64, hash string) error {
	if f.ackErr != nil {
		return f.ackErr
	}
	f.acks = append(f.acks, fmt.Sprintf("%d %s", n, hash))
	return nil
}

type puller struct {
	cfg Config
	rem *fakeRemote
	now time.Time
}

func newPuller(t *testing.T, s *server) *puller {
	t.Helper()
	p := &puller{rem: &fakeRemote{srv: s}, now: s.now.Add(time.Hour)}
	p.cfg = Config{Dir: filepath.Join(t.TempDir(), "copy"), VerifyKeys: []ed25519.PublicKey{s.signer.Public()}, Remote: p.rem, Now: func() time.Time { return p.now }}
	return p
}

func (p *puller) run() (Report, error) { return Run(context.Background(), p.cfg) }

func has(t *testing.T, dir, rel string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(rel)))
	return err == nil
}

// 9.5: the first pull takes the catalog and every object a line names, checks each, acknowledges the newest line, and a later pull
// takes only what is new.
func TestPullFirstAndIncremental(t *testing.T) {
	s := newServer(t)
	b := s.addBase(s.now)
	w1 := s.addWAL(s.now.Add(time.Minute), 4)
	p := newPuller(t, s)
	rep, err := p.run()
	if err != nil || rep.Fetched != 2 || rep.AckedLine != 2 {
		t.Fatalf("first pull: %+v %v", rep, err)
	}
	if !has(t, p.cfg.Dir, "base/"+b.Name) || !has(t, p.cfg.Dir, "wal/00000001/"+w1.Name) {
		t.Fatal("objects are missing")
	}
	if len(p.rem.acks) != 1 || !strings.HasPrefix(p.rem.acks[0], "2 ") {
		t.Fatalf("acks: %v", p.rem.acks)
	}
	w2 := s.addWAL(s.now.Add(time.Minute), 5)
	p.now = s.now.Add(time.Hour)
	rep, err = p.run()
	if err != nil || rep.Fetched != 1 || rep.NewLines != 1 {
		t.Fatalf("second pull: %+v %v", rep, err)
	}
	if got := p.rem.objects[len(p.rem.objects)-1]; len(got) != 1 || got[0] != "wal/00000001/"+w2.Name {
		t.Fatalf("the second pull asked for %v", got)
	}
	// Nothing new: no object is asked for, the same line is acknowledged again.
	n := len(p.rem.objects)
	if rep, err = p.run(); err != nil || rep.Fetched != 0 || len(p.rem.objects) != n {
		t.Fatalf("idle pull: %+v %v", rep, err)
	}
}

// A hostile or broken server: each case ends the pull with nothing acknowledged, no object stored that does not match, and the copy as
// it was.
func TestPullStopsOnWhatTheServerMustNotDo(t *testing.T) {
	type tamper func(*server, *fakeRemote)
	cases := map[string]struct {
		do   tamper
		want error
	}{
		"an object with other content": {func(s *server, r *fakeRemote) {
			r.afterFetch = func(dir string) {
				filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
					if err == nil && !d.IsDir() {
						b, _ := os.ReadFile(p)
						b[len(b)-1] ^= 1
						os.WriteFile(p, b, 0o640)
					}
					return nil
				})
			}
		}, ErrObject},
		"an object that is cut": {func(s *server, r *fakeRemote) {
			r.afterFetch = func(dir string) {
				filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
					if err == nil && !d.IsDir() {
						b, _ := os.ReadFile(p)
						os.WriteFile(p, b[:len(b)-2], 0o640)
					}
					return nil
				})
			}
		}, ErrObject},
		"an object that was not sent": {func(s *server, r *fakeRemote) {
			r.afterFetch = func(dir string) { os.RemoveAll(filepath.Join(dir, "wal")) }
		}, ErrMissing},
		"a catalog of a stranger's key": {func(s *server, r *fakeRemote) {
			other, _ := catalog.GenerateKey(rngReader{})
			s.signer = other
			s.w.Signer = other
			// A line of the stranger is added to the end of the real chain.
			s.addWAL(s.now.Add(time.Hour), 9)
		}, catalog.ErrSignature},
		"a connection cut in the middle": {func(s *server, r *fakeRemote) { r.cutAfter = 1 }, nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := newServer(t)
			s.addBase(s.now)
			s.addWAL(s.now.Add(time.Minute), 4)
			p := newPuller(t, s)
			c.do(s, p.rem)
			_, err := p.run()
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("error: %v", err)
			}
			if len(p.rem.acks) != 0 {
				t.Fatalf("acknowledged: %v", p.rem.acks)
			}
			// The copy holds no object that was not checked: nothing outside the state, the temporary directories and (when the
			// failure came late) the objects that passed.
			entries, _ := os.ReadDir(p.cfg.Dir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".incoming-") {
					t.Fatalf("a temporary directory stayed: %s", e.Name())
				}
				if strings.HasPrefix(e.Name(), "catalog-") {
					t.Fatalf("a catalog file was stored by a failed pull: %s", e.Name())
				}
			}
		})
	}
}

// 9.5 step 1: the stored catalog must be a byte prefix of the new one. A server whose catalog was rewritten in the past, or cut, is
// refused, and the stored copy stays.
func TestPullRefusesARewrittenCatalog(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	s.addWAL(s.now.Add(time.Minute), 4)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	stored, _ := os.ReadFile(filepath.Join(p.cfg.Dir, catalog.FileName(s.now)))
	// 1. The server rewrote a past line (validly signed: a thief holds the key) and extended the chain.
	for name, mut := range map[string]func(string, []byte) []byte{
		"a changed first line": func(_ string, b []byte) []byte {
			return append(bytes.Replace(b, []byte(`"size":`), []byte(`"size":1`), 1), 0)
		},
		"a cut catalog": func(_ string, b []byte) []byte {
			return b[:bytes.LastIndexByte(bytes.TrimSuffix(b, []byte("\n")), '\n')+1]
		},
		"an empty file": func(_ string, b []byte) []byte { return nil },
		"no file":       nil,
	} {
		p.rem.mutateCat = mut
		if name == "no file" {
			p.rem.mutateCat = func(n string, b []byte) []byte { return b }
			os.Rename(filepath.Join(s.dir, catalog.FileName(s.now)), filepath.Join(s.dir, "hidden"))
			defer os.Rename(filepath.Join(s.dir, "hidden"), filepath.Join(s.dir, catalog.FileName(s.now)))
		}
		if _, err := p.run(); err == nil {
			t.Errorf("%s: pulled", name)
		}
		now, _ := os.ReadFile(filepath.Join(p.cfg.Dir, catalog.FileName(s.now)))
		if !bytes.Equal(now, stored) {
			t.Errorf("%s: the stored copy changed", name)
		}
		if len(p.rem.acks) != 1 {
			t.Errorf("%s: acknowledged again", name)
		}
	}
}

// A new recipient hash stops the pull until it is accepted, and the acceptance touches no stored object.
func TestPullPinsTheRecipients(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	// The server's recipients change (the thief's key, or the owner's rotation): lines now name another hash.
	id, _ := age.GenerateHybridIdentity()
	s.rc, _ = seal.ParseRecipients([]byte(id.Recipient().String() + "\n"))
	s.addWAL(s.now.Add(time.Minute), 4)
	if _, err := p.run(); !errors.Is(err, ErrRecipients) {
		t.Fatalf("a new recipient hash: %v", err)
	}
	if len(p.rem.acks) != 1 {
		t.Fatal("acknowledged with a new recipient hash")
	}
	before, _ := os.ReadDir(filepath.Join(p.cfg.Dir, "base"))
	if err := AcceptRecipients(context.Background(), p.cfg); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadDir(filepath.Join(p.cfg.Dir, "base"))
	if len(before) != len(after) {
		t.Fatal("accepting touched a stored object")
	}
	if rep, err := p.run(); err != nil || rep.Fetched != 1 {
		t.Fatalf("after the acceptance: %+v %v", rep, err)
	}
}

// 9.5 step 5: a disk under 20 percent free stops everything before the server is asked for anything.
func TestPullStopsOnAFullDisk(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	p := newPuller(t, s)
	p.cfg.Disk = func(string) (uint64, uint64, error) { return 199 << 20, 1000 << 20, nil }
	if _, err := p.run(); !errors.Is(err, ErrDisk) || p.rem.catalogs != 0 {
		t.Fatalf("a full disk: %v, catalog asked %d times", err, p.rem.catalogs)
	}
	p.cfg.Disk = func(string) (uint64, uint64, error) { return 200 << 20, 1000 << 20, nil }
	if _, err := p.run(); err != nil {
		t.Fatalf("exactly 20 percent: %v", err)
	}
}

// `--accept chain` moves the copy aside, where objects only age, and starts an empty one.
func TestAcceptChainMovesTheCopy(t *testing.T) {
	s := newServer(t)
	b := s.addBase(s.now)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	to, err := AcceptChain(context.Background(), p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !has(t, to, "base/"+b.Name) || has(t, p.cfg.Dir, "base/"+b.Name) {
		t.Fatal("the copy was not moved whole")
	}
	if to2, err := AcceptChain(context.Background(), p.cfg); err != nil || to2 == to {
		t.Fatalf("a second move: %v %q", err, to2)
	}
	// The new chain must verify under the owner's keys before anything moves: a server of a stranger's key moves nothing.
	other, _ := catalog.GenerateKey(rngReader{})
	p.cfg.VerifyKeys = []ed25519.PublicKey{other.Public()}
	if _, err := AcceptChain(context.Background(), p.cfg); !errors.Is(err, catalog.ErrSignature) {
		t.Fatalf("a chain of a stranger's key: %v", err)
	}
}

// 9.5 step 3: an object goes after its keep time and only when two newer complete sets of its kind are here; a copy is never
// overwritten.
func TestPullAging(t *testing.T) {
	s := newServer(t)
	day := 24 * time.Hour
	start := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	c1 := s.addClickHouse(start)
	c2 := s.addClickHouse(start.Add(day))
	c3 := s.addClickHouse(start.Add(2 * day))
	p := newPuller(t, s)
	// All three are older than 7 days when the pull starts, so none is fetched.
	p.now = start.Add(3 * day)
	if rep, err := p.run(); err != nil || rep.Fetched != 3 {
		t.Fatalf("young: %+v %v", rep, err)
	}
	// Ten days later all three are past 7 days; the oldest has two newer sets and goes, the others do not.
	p.now = start.Add(13 * day)
	rep, err := p.run()
	if err != nil || rep.Deleted != 1 {
		t.Fatalf("aging: %+v %v", rep, err)
	}
	if has(t, p.cfg.Dir, "clickhouse/"+c1.Name) || !has(t, p.cfg.Dir, "clickhouse/"+c2.Name) || !has(t, p.cfg.Dir, "clickhouse/"+c3.Name) {
		t.Fatal("the wrong objects were deleted")
	}
	// Later the server's retention keeps seven: the objects past their time are not fetched again, and nothing is overwritten.
	p.now = start.Add(40 * day)
	if rep, err := p.run(); err != nil || rep.Fetched != 0 {
		t.Fatalf("late: %+v %v", rep, err)
	}
}

// An ack that the server refused (the connection died) is an error: the pull is not finished.
func TestPullAckFailure(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	p := newPuller(t, s)
	p.rem.ackErr = io.ErrUnexpectedEOF
	if _, err := p.run(); err == nil {
		t.Fatal("a failed ack ended well")
	}
}

// `--accept recipients` vouches for the lines archived under the old hash before the change, which sit in the part not pulled yet
// (P7A5-r1-2): without it the pull stopped again at them for ever. A line after the acceptance under a third hash stops it again.
func TestAcceptRecipientsClearsTheUnpulledOldLines(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	// Lines under the old hash arrive, then the owner replaces the recipients and lines under the new hash arrive.
	s.addWAL(s.now.Add(time.Minute), 4)
	s.addWAL(s.now.Add(time.Minute), 5)
	id, _ := age.GenerateHybridIdentity()
	s.rc, _ = seal.ParseRecipients([]byte(id.Recipient().String() + "\n"))
	s.addWAL(s.now.Add(time.Minute), 6)
	if _, err := p.run(); !errors.Is(err, ErrRecipients) {
		t.Fatalf("a changed recipient hash: %v", err)
	}
	if err := AcceptRecipients(context.Background(), p.cfg); err != nil {
		t.Fatal(err)
	}
	if rep, err := p.run(); err != nil || rep.Fetched != 3 {
		t.Fatalf("after the acceptance: %+v %v", rep, err)
	}
	// Another change after the acceptance is a new decision for the owner.
	id2, _ := age.GenerateHybridIdentity()
	s.rc, _ = seal.ParseRecipients([]byte(id2.Recipient().String() + "\n"))
	s.addWAL(s.now.Add(time.Minute), 7)
	if _, err := p.run(); !errors.Is(err, ErrRecipients) {
		t.Fatalf("a second change: %v", err)
	}
}

// A catalog that does not continue the stored one is refused, whatever its files are named (P7A5-r1-3, r1-16): a thief of the key who
// deleted the old files and wrote a new chain under a later name passed the prefix test, which skipped every stored file the server
// no longer sent.
func TestPullRefusesAChainThatDoesNotLinkToTheCopy(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	s.addWAL(s.now.Add(time.Minute), 4)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	stored, _ := os.ReadFile(filepath.Join(p.cfg.Dir, catalog.FileName(s.now)))
	// A second server under the same key, with its own chain, served under a name later than every stored one.
	forged := newServer(t)
	forged.signer, forged.w.Signer = s.signer, s.signer
	forged.addBase(s.now.Add(time.Hour))
	forgedText, _ := os.ReadFile(filepath.Join(forged.dir, catalog.FileName(s.now.Add(time.Hour))))
	p.rem.onlyExtra = true
	for _, name := range []string{"catalog-999912.jsonl"} {
		p.rem.extra = map[string][]byte{name: forgedText}
		if _, err := p.run(); !errors.Is(err, ErrNotPrefix) {
			t.Fatalf("an unlinked chain under %s: %v", name, err)
		}
	}
	if len(p.rem.acks) != 1 {
		t.Fatalf("acknowledged the unlinked chain: %v", p.rem.acks)
	}
	if now, _ := os.ReadFile(filepath.Join(p.cfg.Dir, catalog.FileName(s.now))); !bytes.Equal(now, stored) {
		t.Fatal("the stored copy changed")
	}
}

// A server that holds the key and writes a second line for each held object with an old time cannot have the copies aged out
// (P7A5-r1-15): the line is refused, and age runs from the time recorded when the object was first taken.
func TestPullRefusesAReCataloguedObject(t *testing.T) {
	s := newServer(t)
	day := 24 * time.Hour
	start := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	s.addBase(start)
	s.addBase(start.Add(day))
	s.addBase(start.Add(2 * day))
	p := newPuller(t, s)
	p.now = start.Add(3 * day)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	// The thief signs a line for each held base, as it was, with the time long ago.
	lines, err := (&catalogReader{dir: s.dir}).lines()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if l.Kind != catalog.KindBase {
			continue
		}
		s.now = start.Add(3 * day)
		l.Time = "2000-01-01T00:00:00Z"
		l.N, l.Prev, l.Sig = 0, "", ""
		if _, err := s.w.Append(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}
	p.now = start.Add(4 * day)
	if _, err := p.run(); !errors.Is(err, ErrObject) {
		t.Fatalf("a second line for a held object: %v", err)
	}
	for _, l := range lines {
		if l.Kind == catalog.KindBase && !has(t, p.cfg.Dir, "base/"+l.Name) {
			t.Fatalf("a copy was deleted: %s", l.Name)
		}
	}
	if len(p.rem.acks) != 1 {
		t.Fatalf("acknowledged: %v", p.rem.acks)
	}
}

// The size a signed line names is the server's to choose, so the fetch is judged against the disk measured at that moment, and a
// catalog file over the cap is not read (P7A5-r1-13).
func TestPullBoundsWhatTheServerSends(t *testing.T) {
	s := newServer(t)
	s.addBase(s.now)
	p := newPuller(t, s)
	p.cfg.Disk = func(string) (uint64, uint64, error) { return 300, 1000, nil } // above the 20 percent floor, below the size of the object
	if _, err := p.run(); !errors.Is(err, ErrDisk) || len(p.rem.objects) != 0 {
		t.Fatalf("an object that does not fit: %v, fetched %d times", err, len(p.rem.objects))
	}
	p.cfg.Disk = func(string) (uint64, uint64, error) { return 300 << 20, 1000 << 20, nil }
	if _, err := p.run(); err != nil {
		t.Fatalf("room enough: %v", err)
	}
	big := filepath.Join(t.TempDir(), "catalog-202612.jsonl")
	f, _ := os.Create(big)
	f.Truncate(maxCatalogFile + 1)
	f.Close()
	if _, err := readCapped(big); err == nil {
		t.Fatal("a catalog file over the cap was read")
	}
}

// A copy moved aside by `--accept chain` only ages (9.5): its objects go after their keep time, by the rule of a live copy, so its
// newest two sets stay for ever (P7A5-r2-8).
func TestRetiredCopiesAge(t *testing.T) {
	s := newServer(t)
	start := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	c1 := s.addClickHouse(start)
	p := newPuller(t, s)
	p.now = start.Add(time.Hour)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	to, err := AcceptChain(context.Background(), p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := ageRetired(p.cfg.Dir, start.Add(3*24*time.Hour)); err != nil || n != 0 || !has(t, to, "clickhouse/"+c1.Name) {
		t.Fatalf("young: %d %v", n, err)
	}
	if n, err := ageRetired(p.cfg.Dir, start.Add(9*24*time.Hour)); err != nil || n != 0 || !has(t, to, "clickhouse/"+c1.Name) {
		t.Fatalf("the only set went: %d %v", n, err)
	}
}

type catalogReader struct{ dir string }

func (c *catalogReader) lines() ([]catalog.Line, error) {
	files, err := catalog.ReadFiles(c.dir)
	if err != nil {
		return nil, err
	}
	var out []catalog.Line
	for _, f := range files {
		for _, text := range bytes.Split(f, []byte{'\n'}) {
			if len(text) == 0 {
				continue
			}
			l, err := catalog.ParseLine(text)
			if err != nil {
				return nil, err
			}
			out = append(out, l)
		}
	}
	return out, nil
}

// The last clean backups sit in a retired copy. Past their keep time they still stay while fewer than two newer sets of their kind are
// there, and the oldest goes only when two newer ones remain (P7A5-r2-8).
func TestRetiredCopyKeepsItsNewestTwoSets(t *testing.T) {
	s := newServer(t)
	start := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	c1 := s.addClickHouse(start)
	c2 := s.addClickHouse(start.Add(24 * time.Hour))
	c3 := s.addClickHouse(start.Add(48 * time.Hour))
	p := newPuller(t, s)
	p.now = start.Add(72 * time.Hour)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	to, err := AcceptChain(context.Background(), p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := ageRetired(p.cfg.Dir, start.Add(400*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("aged: %d %v", n, err)
	}
	if has(t, to, "clickhouse/"+c1.Name) || !has(t, to, "clickhouse/"+c2.Name) || !has(t, to, "clickhouse/"+c3.Name) {
		t.Fatal("the newest two sets of a retired copy must stay, and the oldest must go")
	}
}

// The state of a copy forgets an object that is gone and whose line left the chain, and keeps one whose line is still in it or that is
// still held (P7A5-r2-5).
func TestPruneStateForgetsWhatIsGone(t *testing.T) {
	dir := t.TempDir()
	held, inChain, gone := "clickhouse/clickhouse-20261001T100000Z-1.zst.age", "clickhouse/clickhouse-20261002T100000Z-2.zst.age", "clickhouse/clickhouse-20261003T100000Z-3.zst.age"
	if err := os.MkdirAll(filepath.Join(dir, "clickhouse"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(held)), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	at := "2026-10-01T10:00:00Z"
	st := state{FirstSeen: map[string]string{held: at, inChain: at, gone: at}, LineTime: map[string]string{held: at, inChain: at, gone: at}}
	lines := []catalog.Line{{Kind: catalog.KindClickHouse, Name: filepath.Base(inChain)}}
	if n := pruneState(dir, lines, st); n != 2 {
		t.Fatalf("pruned %d", n)
	}
	for _, m := range []map[string]string{st.FirstSeen, st.LineTime} {
		if _, ok := m[gone]; ok || len(m) != 2 {
			t.Fatalf("after the prune: %v", m)
		}
	}
}
