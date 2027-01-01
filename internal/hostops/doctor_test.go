package hostops

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// doctorRig builds a scratch host that satisfies every row of 9.4, with an owner function that reads the owner from a map keyed by path
// (a test is not root, so the real owners cannot be made).
type doctorRig struct {
	env    DoctorEnv
	owners map[string][2]int
	nft    string
	health string
	down   string // a unit that is not active
}

func (r *doctorRig) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "nft" {
		if r.nft == "" {
			return nil, errors.New("no table")
		}
		return []byte(r.nft), nil
	}
	if name == "systemctl" && len(args) == 3 && args[0] == "is-active" {
		if args[2] == r.down {
			return nil, errors.New("inactive")
		}
		return nil, nil
	}
	return nil, errors.New("unexpected program")
}

func (r *doctorRig) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

func (r *doctorRig) Do(_ context.Context, verb string, _ ...string) ([]byte, error) {
	if verb != "health" {
		return nil, errors.New("unexpected verb")
	}
	return []byte(r.health), nil
}

func newDoctorRig(t *testing.T) *doctorRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file modes and owners are read on Linux")
	}
	p := scratchPaths(t)
	p.HostTool.StateDir = filepath.Join(filepath.Dir(p.Opt), "state")
	p.Firewall.StateDir = p.HostTool.StateDir
	r := &doctorRig{owners: map[string][2]int{}, nft: "chain input { policy drop }\nchain forward { policy drop }\n",
		health: "api running healthy 0\nweb-panel running  0\nmigrate exited  0\n"}
	mk := func(path string, mode os.FileMode, uid, gid int, dir bool) {
		if dir {
			if err := os.MkdirAll(path, mode); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		r.owners[path] = [2]int{uid, gid}
	}
	for _, d := range []string{p.Opt, filepath.Join(p.Opt, "current"), filepath.Join(p.Opt, "current", "deploy"), filepath.Join(p.Opt, "current", "deploy", "caddy")} {
		mk(d, 0o755, 0, 0, true)
	}
	mk(filepath.Join(p.Opt, "current", "deploy", "caddy", "Caddyfile"), 0o644, 0, 0, false)
	for _, d := range []string{filepath.Dir(p.Opt), filepath.Join(p.Opt, "current", "scripts"), filepath.Join(p.Opt, "current", "host")} {
		mk(d, 0o755, 0, 0, true)
	}
	mk(filepath.Join(p.Opt, "current", "scripts", "host-compose.sh"), 0o644, 0, 0, false)
	mk(filepath.Join(p.Opt, "current", "host", "ctrlz"), 0o644, 0, 0, false)
	for _, s := range dirSpecs(p) {
		mk(s.path, s.mode, s.uid, s.uid, true)
	}
	mk(filepath.Join(p.Secrets, "pg_password"), 0o444, 0, 0, false)
	mk(filepath.Join(p.Secrets, "kek_root"), 0o400, 0, 0, false)
	mk(p.Trust, 0o755, 0, 0, true)
	mk(filepath.Join(p.Trust, "root.json"), 0o644, 0, 0, false)
	if err := os.WriteFile(p.EtcGroup, []byte("_chrony:x:990:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nts := filepath.Join(p.Chrony, "ctrlz-nts")
	mk(nts, os.ModeSetgid|0o750, serviceUID, 990, true)
	mk(filepath.Join(nts, "ntske.key"), 0o640, serviceUID, 990, false)
	if err := os.MkdirAll(p.Firewall.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	fw := `{"checked_at":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","failures":[],"input_changed":{}}`
	if err := os.WriteFile(filepath.Join(p.Firewall.StateDir, "firewall.json"), []byte(fw), 0o644); err != nil {
		t.Fatal(err)
	}
	r.env = DoctorEnv{Paths: p, Run: r, Compose: r, Now: func() time.Time { return now },
		FreeGiB: func(string) (int64, error) { return 100, nil },
		Owner:   func(path string, _ os.FileInfo) (int, int, bool) { o, ok := r.owners[path]; return o[0], o[1], ok }}
	return r
}

func (r *doctorRig) run(t *testing.T) map[string]DoctorCheck {
	t.Helper()
	got := map[string]DoctorCheck{}
	for _, c := range Doctor(context.Background(), r.env) {
		got[c.Name] = c
	}
	return got
}

func TestDoctorPassesAHostThatMeetsTheTable(t *testing.T) {
	r := newDoctorRig(t)
	for name, c := range r.run(t) {
		if !c.OK {
			t.Errorf("row %q failed on a good host: %s", name, c.Detail)
		}
	}
}

func TestDoctorFailsEachRowItsOwnWay(t *testing.T) {
	cases := []struct {
		name, row string
		mut       func(r *doctorRig)
	}{
		{"a config file group-writable", "config files", func(r *doctorRig) {
			_ = os.Chmod(filepath.Join(r.env.Paths.Opt, "current", "deploy", "caddy", "Caddyfile"), 0o664)
		}},
		{"a config file owned by the service", "config files", func(r *doctorRig) {
			r.owners[filepath.Join(r.env.Paths.Opt, "current", "deploy", "caddy", "Caddyfile")] = [2]int{serviceUID, 0}
		}},
		{"the release directory writable by the group", "config files", func(r *doctorRig) { _ = os.Chmod(filepath.Join(r.env.Paths.Opt, "current"), 0o775) }},
		{"the install directory owned by another user", "config files", func(r *doctorRig) { r.owners[r.env.Paths.Opt] = [2]int{1000, 1000} }},
		{"the directory above the install writable by the group", "config files", func(r *doctorRig) { _ = os.Chmod(filepath.Dir(r.env.Paths.Opt), 0o775) }},
		{"the scripts directory open", "config files", func(r *doctorRig) { _ = os.Chmod(filepath.Join(r.env.Paths.Opt, "current", "scripts"), 0o777) }},
		{"a script owned by another user", "config files", func(r *doctorRig) {
			r.owners[filepath.Join(r.env.Paths.Opt, "current", "scripts", "host-compose.sh")] = [2]int{1000, 1000}
		}},
		{"the host tool of the release writable by anyone", "config files", func(r *doctorRig) {
			_ = os.Chmod(filepath.Join(r.env.Paths.Opt, "current", "host", "ctrlz"), 0o666)
		}},
		// Only the link is another user's: what it leads to is right, so nothing but the look at the link itself finds this.
		{"the install directory a link of another user", "config files", func(r *doctorRig) {
			opt := r.env.Paths.Opt
			_ = os.Rename(opt, opt+"-disk")
			_ = os.Symlink(opt+"-disk", opt)
			own := r.env.Owner
			r.env.Owner = func(path string, fi os.FileInfo) (int, int, bool) {
				if path == opt && fi.Mode()&os.ModeSymlink != 0 {
					return 1000, 1000, true
				}
				return own(path, fi)
			}
		}},
		{"a secret that anyone writes", "secrets", func(r *doctorRig) { _ = os.Chmod(filepath.Join(r.env.Paths.Secrets, "pg_password"), 0o666) }},
		{"the secrets directory open", "secrets", func(r *doctorRig) { _ = os.Chmod(r.env.Paths.Secrets, 0o755) }},
		{"inbox owned by root", "service directories", func(r *doctorRig) {
			r.owners[filepath.Join(r.env.Paths.Srv, "inbox")] = [2]int{0, 0}
		}},
		{"trust file writable by the service", "trust", func(r *doctorRig) {
			r.owners[filepath.Join(r.env.Paths.Trust, "root.json")] = [2]int{serviceUID, serviceUID}
		}},
		{"nts directory without the group", "chrony nts directory", func(r *doctorRig) {
			r.owners[filepath.Join(r.env.Paths.Chrony, "ctrlz-nts")] = [2]int{serviceUID, 0}
		}},
		{"a full disk", "free space", func(r *doctorRig) { r.env.FreeGiB = func(string) (int64, error) { return 2, nil } }},
		{"no table", "firewall table", func(r *doctorRig) { r.nft = "" }},
		{"a table that accepts by default", "firewall table", func(r *doctorRig) { r.nft = "chain input { policy accept }\nchain forward { policy drop }\n" }},
		{"the path unit dropped at boot", "firewall units", func(r *doctorRig) { r.down = "ctrlz-firewall.path" }},
		{"the timer dropped at boot", "firewall units", func(r *doctorRig) { r.down = "ctrlz-firewall.timer" }},
		{"a certificate of chrony that anyone reads", "chrony nts directory", func(r *doctorRig) {
			_ = os.Chmod(filepath.Join(r.env.Paths.Chrony, "ctrlz-nts", "ntske.key"), 0o644)
		}},
		{"a stale firewall state on a release", "firewall state", func(r *doctorRig) {
			r.env.Now = func() time.Time { return time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC) }
		}},
		{"an unhealthy service", "services", func(r *doctorRig) { r.health = "api running unhealthy 0\n" }},
		{"a one-shot that failed", "services", func(r *doctorRig) { r.health = "api running healthy 0\nmigrate exited  1\n" }},
		{"no service up", "services", func(r *doctorRig) { r.health = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newDoctorRig(t)
			// "current" is a link on a real host; here a directory stands in for it, which Lstat reports as present all the same.
			c.mut(r)
			got := r.run(t)
			if got[c.row].OK {
				t.Fatalf("row %q passed: %s", c.row, got[c.row].Detail)
			}
			for name, other := range got {
				if name != c.row && !other.OK {
					t.Errorf("row %q failed too: %s", name, other.Detail)
				}
			}
		})
	}
}

func TestDoctorReportsKekRootWithoutLeakingAnything(t *testing.T) {
	r := newDoctorRig(t)
	got := r.run(t)["kek_root"]
	if !strings.Contains(got.Detail, "is on this host") {
		t.Errorf("detail %q", got.Detail)
	}
	_ = os.Remove(filepath.Join(r.env.Paths.Secrets, "kek_root"))
	if got := r.run(t)["kek_root"]; !strings.Contains(got.Detail, "not on this host") {
		t.Errorf("detail after removal %q", got.Detail)
	}
}

// A name under a directory a service writes can hold an escape sequence; doctor prints its details to root's terminal (O10-r1-9 of
// round 2). The pure function runs everywhere; the row test needs the file modes of Linux.
func TestPrintableWritesEveryControlByteAsAnEscape(t *testing.T) {
	got := printable("a\x1b[2J\x1b]0;x\x07 b\r\n\x7f \xc3\xa9 ok /etc/chrony/ctrlz-nts/f")
	if strings.ContainsAny(got, "\x1b\x07\r\n\x7f") || strings.ContainsRune(got, 0xc3) {
		t.Fatalf("a control or non-ASCII byte got through: %q", got)
	}
	if want := `a\x1b[2J\x1b]0;x\x07 b\x0d\x0a\x7f \xc3\xa9 ok /etc/chrony/ctrlz-nts/f`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestDoctorRowNamingAHostileFileNameHoldsNoEscape(t *testing.T) {
	r := newDoctorRig(t)
	bad := filepath.Join(r.env.Paths.Chrony, "ctrlz-nts", "\x1b[2K\x1b[1Aok")
	if err := os.WriteFile(bad, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bad, 0o666); err != nil {
		t.Fatal(err)
	}
	r.owners[bad] = [2]int{serviceUID, 990}
	row := r.run(t)["chrony nts directory"]
	if row.OK {
		t.Fatal("a world-writable file in the NTS directory passed")
	}
	if strings.Contains(row.Detail, "\x1b") || !strings.Contains(row.Detail, `\x1b[2K`) {
		t.Fatalf("the detail prints the name raw: %q", row.Detail)
	}
}

// A rotation keeps the old key at 0400 until the owner deletes it (P7 10.6, p6-ops 4.2): the secrets row must not go red for it, and
// must still go red for an old key that anyone can write, or for a file that only looks like one.
func TestDoctorAcceptsAKeptOldKeyAt0400Only(t *testing.T) {
	old := "policy_key." + strings.Repeat("ab", 8) + ".old"
	for _, c := range []struct {
		name, file string
		mode       os.FileMode
		ok         bool
	}{
		{"policy old key 0400", old, 0o400, true},
		{"catalog old key 0400", "catalog_key.0123456789abcdef.old", 0o400, true},
		{"old key anyone can write", old, 0o666, false},
		{"another secret at 0400", "pg_password.old", 0o400, false},
		{"id that is not hex", "policy_key.not-an-id.old", 0o400, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDoctorRig(t)
			path := filepath.Join(r.env.Paths.Secrets, c.file)
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, c.mode); err != nil {
				t.Fatal(err)
			}
			r.owners[path] = [2]int{0, 0}
			if got := r.run(t)["secrets"]; got.OK != c.ok {
				t.Fatalf("secrets row OK=%v (want %v): %s", got.OK, c.ok, got.Detail)
			}
		})
	}
}
