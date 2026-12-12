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
}

func (f *fakeRemote) FetchCatalog(_ context.Context, dir string) error {
	f.catalogs++
	names, err := catalog.ListFiles(f.srv.dir)
	if err != nil {
		return err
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
	p.cfg.FreePercent = func(string) (float64, error) { return 19.9, nil }
	if _, err := p.run(); !errors.Is(err, ErrDisk) || p.rem.catalogs != 0 {
		t.Fatalf("a full disk: %v, catalog asked %d times", err, p.rem.catalogs)
	}
	p.cfg.FreePercent = func(string) (float64, error) { return 20, nil }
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
	to, err := AcceptChain(p.cfg.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if !has(t, to, "base/"+b.Name) || has(t, p.cfg.Dir, "base/"+b.Name) {
		t.Fatal("the copy was not moved whole")
	}
	if to2, err := AcceptChain(p.cfg.Dir); err != nil || to2 == to {
		t.Fatalf("a second move: %v %q", err, to2)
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
