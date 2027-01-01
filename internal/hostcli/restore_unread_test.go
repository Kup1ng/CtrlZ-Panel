package hostcli

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// drainChain is a signed catalog with objects that open: a base and its WAL segment 3, sealed for a test identity. The r7 chain only
// hashes its objects, and these tests run a restore up to its recovery.
type drainChain struct {
	t   *testing.T
	id  *age.HybridIdentity
	rc  *seal.Recipients
	w   *catalog.Writer
	vk  string
	now time.Time
}

const drainSys = "7512345678901234567"

func drainTar(t *testing.T, files map[string][]byte, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, n := range names {
		if err := w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(files[n]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func (c *drainChain) seal(repo, rel string, body []byte) seal.Result {
	c.t.Helper()
	var obj bytes.Buffer
	res, err := seal.Seal(&obj, bytes.NewReader(body), c.rc)
	if err != nil {
		c.t.Fatal(err)
	}
	r7Put(c.t, repo, rel, obj.Bytes())
	return res
}

// wal archives segment seg of timeline 1 into repo, as a `wal` run does.
func (c *drainChain) wal(repo string, seg byte, body string) {
	c.t.Helper()
	name := "0000000100000000000000" + string([]byte{'0', '0' + seg}) + ".zst.age"
	res := c.seal(repo, "wal/00000001/"+name, []byte(body))
	w := *c.w
	w.Dir = repo
	c.now = c.now.Add(time.Minute)
	if _, err := w.Append(context.Background(), catalog.Line{Kind: catalog.KindWAL, Name: name, Size: res.CipherSize, SHA256: res.CipherSHA256, Plain: res.PlainSHA256,
		SysID: drainSys, Rcpt: c.rc.Hash, Timeline: 1}); err != nil {
		c.t.Fatal(err)
	}
}

func newDrainChain(t *testing.T, repo string) *drainChain {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := seal.ParseRecipients([]byte(id.Recipient().String() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := catalog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &drainChain{t: t, id: id, rc: rc, now: r7Now.Add(-3 * time.Hour), vk: filepath.Join(t.TempDir(), "verify.pub")}
	c.w = &catalog.Writer{Dir: repo, Signer: s, Lock: &r6Lock{}, Now: func() time.Time { return c.now }, Mode: 0o640}
	if err := os.WriteFile(c.vk, []byte(s.PublicText()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	inside := map[string][]byte{"PG_VERSION": []byte("18\n"), "000000010000000000000003": []byte("w")}
	parts := map[string][]byte{
		"base.tar": drainTar(t, inside, "PG_VERSION"), "pg_wal.tar": drainTar(t, inside, "000000010000000000000003"), "backup_manifest": []byte("{}"),
	}
	res := c.seal(repo, "base/base-20261201T090000Z-1.zst.age", drainTar(t, parts, "base.tar", "pg_wal.tar", "backup_manifest"))
	at := func(d time.Duration) string { return c.now.Add(d).UTC().Format(catalog.TimeLayout) }
	if _, err := c.w.Append(context.Background(), catalog.Line{Kind: catalog.KindBase, Name: "base-20261201T090000Z-1.zst.age", Size: res.CipherSize, SHA256: res.CipherSHA256,
		SysID: drainSys, Rcpt: rc.Hash, Timeline: 1, StartLSN: "0/3000028", EndLSN: "0/3000100", StartTime: at(-2 * time.Second), EndTime: at(0), Time: at(0),
		PGVersion: "18.7", Migration: 138, Release: "1.0.0", Counts: &catalog.Counts{AdminUsers: 1, Plans: 1, Tenants: 1, Users: 1, AuditLog: 1}}); err != nil {
		t.Fatal(err)
	}
	c.wal(repo, 3, "wal three")
	return c
}

// drainHost runs a restore as far as its recovery: its drain archives segment 4, as the real one does, and its recovery asks for it.
type drainHost struct {
	restore.Host
	data, work, feed string
	drain            func()
	answer           string // what recovery got for segment 4
	target           time.Time
}

func (h *drainHost) DataDir() string                               { return h.data }
func (h *drainHost) WorkDir() string                               { return h.work }
func (h *drainHost) FeedDir() string                               { return h.feed }
func (h *drainHost) StopServices(context.Context) error            { return nil }
func (h *drainHost) OwnDatabase(context.Context) bool              { return true }
func (h *drainHost) DrainWAL(context.Context) error                { h.drain(); return nil }
func (h *drainHost) PlanMoveAside(context.Context) (string, error) { return "", nil }
func (h *drainHost) InstallConfig(context.Context, string) error   { return nil }
func (h *drainHost) Recover(ctx context.Context, rec restore.Recovery, pump func(context.Context) error) (restore.Promotion, error) {
	h.target = rec.Target
	const seg = "000000010000000000000004"
	if err := os.WriteFile(filepath.Join(h.feed, "req", seg), nil, 0o600); err != nil {
		return restore.Promotion{}, err
	}
	if err := pump(ctx); err != nil {
		return restore.Promotion{}, err
	}
	if b, err := os.ReadFile(filepath.Join(h.feed, "out", seg)); err == nil {
		h.answer = string(b)
	} else if _, err := os.Stat(filepath.Join(h.feed, "out", seg+".none")); err == nil {
		h.answer = "none"
	}
	return restore.Promotion{}, errors.New("the test stops here")
}

// A restore to the end of the WAL in place is fed the segment its own drain archived, although step 1 never saw its line. With --repo or
// --last it is not, and that is said twice: with the plan before the confirmation, and after the drain with the count. A restore to a
// time says neither. A run that stopped at its recovery is resumed: with the same --repo, and over a hole in what the drain added. The resume
// is fed the same, and a --to typed with it changes nothing and is said to be ignored.
//
// Mutations: restoreFull without cfg.Reread (the first case gets `none`); either message removed; either message without its gate on a
// target (the --to case); Reread reading the server's repository in place of --repo, or without the anchor (the other cases are then fed
// a segment they were told not to trust); State.Repo not written, or not asked of a resume; Choose refusing the drained hole on a resume; a
// resume honouring --to.
func TestRestoreFullFeedsWhatItsDrainArchivedOrSaysThatItDoesNot(t *testing.T) {
	for _, form := range []string{"in place", "--repo", "--last", "--repo the server's own", "--repo --to", "in place, a hole"} {
		t.Run(form, func(t *testing.T) {
			e, _ := restoreEnv(t)
			server := e.Backup.Paths.Repo
			read := server
			copied := form == "--repo" || form == "--repo --to"
			if copied {
				read = filepath.Join(t.TempDir(), "copy")
			}
			c := newDrainChain(t, read)
			// The drain archives the segment after the newest of the chain, except where it is to leave a hole before its own. The answer
			// is what recovery gets for segment 4.
			drained, body, want := byte(4), "wal four", "wal four"
			args := []string{"--verify-key", c.vk}
			switch form {
			case "--repo", "--repo the server's own":
				args = append(args, "--repo", read)
			case "--repo --to":
				c.wal(read, 4, "wal four")
				drained, body = 5, "wal five"
				args = append(args, "--repo", read, "--to", c.now.UTC().Format(catalog.TimeLayout))
			case "--last":
				files, err := catalog.ReadFiles(server)
				if err != nil {
					t.Fatal(err)
				}
				keys, err := catalogKeys(c.vk)
				if err != nil {
					t.Fatal(err)
				}
				chain, err := catalog.Verify(files, keys, nil)
				if err != nil {
					t.Fatal(err)
				}
				line, hash, _ := chain.Last()
				args = append(args, "--last", formatLast(&catalog.Anchor{N: line.N, Hash: hash}))
			case "in place, a hole":
				drained, body, want = 5, "wal five", "none"
			}
			if form == "--repo" || form == "--last" {
				want = "none"
			}
			args = append(args, "--last-worked", c.now.Add(5*time.Minute).UTC().Format(catalog.TimeLayout))
			host := &drainHost{data: filepath.Join(t.TempDir(), "data"), work: filepath.Join(t.TempDir(), "work"), feed: t.TempDir(),
				drain: func() { c.wal(server, drained, body) }}
			run := func(line ...string) (int, string, string) {
				var out, errb bytes.Buffer
				e := e
				e.Stdout, e.Stderr, e.Stdin = &out, &errb, strings.NewReader("")
				e.Now = func() time.Time { return r7Now }
				rf, code := parseRestoreFull(e, line)
				if rf == nil {
					t.Fatalf("flags: exit %d", code)
				}
				d := RestoreDeps{
					Host:       func(*backup.Env, []catalog.Line, io.Writer) restore.Host { return host },
					Identities: func(string, io.Reader) ([]age.Identity, error) { return []age.Identity{c.id}, nil },
					PGUID:      -1,
					Preflight: PreflightDeps{
						FreeBytes:    func(string) (uint64, error) { return 500 << 30, nil },
						MemAvailable: func() (uint64, error) { return 8 << 30, nil },
						MemTotal:     func() (uint64, error) { return 16 << 30, nil },
					},
				}
				code = restoreFull(context.Background(), e, d, rf)
				return code, out.String(), errb.String()
			}
			limited := form == "--repo" || form == "--last"
			code, out, errs := run(args...)
			_, confirm, ok := strings.Cut(errs, "--confirm ")
			if code != ExitUsage || !ok {
				t.Fatalf("the plan was not asked to be confirmed: %d %q", code, errs)
			}
			confirm = strings.TrimSpace(strings.SplitN(confirm, "\n", 2)[0])
			to := strings.TrimPrefix(confirm, "end-of-wal-")
			if got := strings.Contains(out, "warning: this recovery reads"); got != limited {
				t.Fatalf("the warning before the confirmation: %v, want %v: %q", got, limited, out)
			}
			if limited && !strings.Contains(out, "what was written after "+to+" does not come back") {
				t.Errorf("the warning does not name the end: %q", out)
			}
			code, out, errs = run(append(args, "--confirm", confirm)...)
			if code != ExitFailed || !strings.Contains(errs, "the test stops here") {
				t.Fatalf("the run did not reach the recovery: %d %q %q", code, out, errs)
			}
			if host.answer != want {
				t.Errorf("recovery was fed %q, want %q", host.answer, want)
			}
			if got := strings.Contains(out, "1 WAL segment(s) in the repository of this server"); got != limited {
				t.Errorf("the count after the drain: %v, want %v: %q", got, limited, out)
			}
			if got := strings.Contains(out, "no line of the catalog names WAL segment"); got != (form == "in place, a hole") {
				t.Errorf("the hole in the drained WAL: %v: %q", got, out)
			}
			if copied {
				code, _, errs = run("--verify-key", c.vk, "--resume")
				if code != ExitUsage || !strings.Contains(errs, "give --repo "+read+" with --resume") {
					t.Fatalf("a resume without the --repo of its run: %d %q", code, errs)
				}
			}
			resume := []string{"--verify-key", c.vk, "--resume"}
			if copied || form == "--repo the server's own" {
				resume = append(resume, "--repo", read)
			}
			recorded := host.target
			resume = append(resume, "--to", c.now.Add(-time.Second).UTC().Format(catalog.TimeLayout))
			host.answer = ""
			code, out, errs = run(resume...)
			if code != ExitFailed || !strings.Contains(errs, "the test stops here") {
				t.Fatalf("the resume did not reach the recovery: %d %q %q", code, out, errs)
			}
			if host.answer != want {
				t.Errorf("the resume's recovery was fed %q, want %q", host.answer, want)
			}
			if !host.target.Equal(recorded) {
				t.Errorf("the resume recovers to %v, the run recovered to %v", host.target, recorded)
			}
			if !strings.Contains(out, "the flags given now are ignored") {
				t.Errorf("the --to of the resume is not said to be ignored: %q", out)
			}
		})
	}
}
