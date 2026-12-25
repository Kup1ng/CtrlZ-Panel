package hostops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The drop directory, the reap and the two sweeps of the host verbs of the admin console (p7-admin-ops 10.10.2 Leftovers, 10.10.4 item 3).

type otpRig struct {
	a       AdminOTP
	run     string
	drop    string
	etc     string
	comp    *fakeComposer
	now     time.Time
	asRoot  bool
	outside string // a directory outside the drop that a link points to, with a file in it
}

func newOTPRig(t *testing.T) *otpRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("modes, owners and links are read on Linux")
	}
	d := t.TempDir()
	r := &otpRig{run: filepath.Join(d, "run"), etc: filepath.Join(d, "etc"), comp: &fakeComposer{}, now: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), asRoot: true}
	r.drop = filepath.Join(r.run, "ctrlz", "admin-otp")
	r.outside = filepath.Join(d, "outside")
	for _, p := range []string{r.run, r.etc, r.outside} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r.outside, "victim"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.a = AdminOTP{Run: r.run, Drop: r.drop, Etc: r.etc, Compose: r.comp, Now: func() time.Time { return r.now },
		// A test is not root: the owner of every file is "root" unless the test says otherwise.
		Owner: func(os.FileInfo) (int, int, bool) {
			if r.asRoot {
				return 0, 0, true
			}
			return 1000, 1000, true
		}}
	return r
}

func (r *otpRig) put(t *testing.T, name string, age time.Duration) string {
	t.Helper()
	p := filepath.Join(r.drop, name)
	if err := os.WriteFile(p, []byte("not-a-real-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := r.now.Add(-age)
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
	return p
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestPrepareMakesTheDropAs0700AndAcceptsIt(t *testing.T) {
	r := newOTPRig(t)
	if err := r.a.Prepare(false); !errors.Is(err, ErrDropAbsent) {
		t.Fatalf("an absent directory: %v", err)
	}
	if err := r.a.Prepare(true); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Dir(r.drop), r.drop} {
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	if err := r.a.Prepare(false); err != nil {
		t.Fatalf("a good directory: %v", err)
	}
}

func TestPrepareRefusesALooseOrForeignDirectoryAndRepairsNothing(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(t *testing.T, r *otpRig)
	}{
		{"drop 0750", func(t *testing.T, r *otpRig) { _ = os.Chmod(r.drop, 0o750) }},
		{"drop 0701", func(t *testing.T, r *otpRig) { _ = os.Chmod(r.drop, 0o701) }},
		{"parent writable by group", func(t *testing.T, r *otpRig) { _ = os.Chmod(filepath.Dir(r.drop), 0o770) }},
		{"parent writable by other", func(t *testing.T, r *otpRig) { _ = os.Chmod(filepath.Dir(r.drop), 0o702) }},
		{"drop is a link", func(t *testing.T, r *otpRig) {
			_ = os.Remove(r.drop)
			if err := os.Symlink(r.outside, r.drop); err != nil {
				t.Skip("no links here")
			}
		}},
		{"parent is a link", func(t *testing.T, r *otpRig) {
			_ = os.RemoveAll(filepath.Dir(r.drop))
			if err := os.Symlink(r.outside, filepath.Dir(r.drop)); err != nil {
				t.Skip("no links here")
			}
		}},
		{"drop is a file", func(t *testing.T, r *otpRig) {
			_ = os.Remove(r.drop)
			_ = os.WriteFile(r.drop, nil, 0o600)
		}},
		{"owner is not root", func(t *testing.T, r *otpRig) { r.asRoot = false }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newOTPRig(t)
			if err := r.a.Prepare(true); err != nil {
				t.Fatal(err)
			}
			c.break_(t, r)
			before, _ := os.Lstat(r.drop)
			for _, create := range []bool{true, false} {
				err := r.a.Prepare(create)
				var de *DropError
				if !errors.As(err, &de) {
					t.Fatalf("create=%v: %v, want a DropError", create, err)
				}
				if strings.Contains(de.Error(), r.run) {
					t.Errorf("the refusal names a path of the host: %q", de.Error())
				}
			}
			if after, err := os.Lstat(r.drop); err == nil && before != nil && after.Mode() != before.Mode() {
				t.Errorf("the mode was repaired: %v then %v", before.Mode(), after.Mode())
			}
		})
	}
}

func TestSweepDropRemovesOldFilesAndKeepsTheRest(t *testing.T) {
	r := newOTPRig(t)
	if err := r.a.Prepare(true); err != nil {
		t.Fatal(err)
	}
	old := r.put(t, "reset-password-old", 26*time.Hour)
	fresh := r.put(t, "reset-password-new", time.Hour)
	edge := r.put(t, "reset-totp-edge", 24*time.Hour)
	// A link to a file outside, however old, is left alone and its target is untouched; so is a directory.
	link := filepath.Join(r.drop, "link")
	if err := os.Symlink(filepath.Join(r.outside, "victim"), link); err != nil {
		t.Skip("no links here")
	}
	sub := filepath.Join(r.drop, "dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{sub} {
		at := r.now.Add(-48 * time.Hour)
		_ = os.Chtimes(p, at, at)
	}
	n, err := r.a.SweepDrop()
	if err != nil || n != 1 {
		t.Fatalf("removed %d, %v", n, err)
	}
	if exists(old) {
		t.Error("a 26-hour-old file stayed")
	}
	for _, p := range []string{fresh, edge, link, sub, filepath.Join(r.outside, "victim")} {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
}

func TestSweepRunRemovesTheRunDirectoriesOfBothNamesAndNeverFollowsALink(t *testing.T) {
	r := newOTPRig(t)
	mk := func(name string) string {
		p := filepath.Join(r.run, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		// A leftover of a SIGKILLed run: a directory with an otp file in it.
		if err := os.WriteFile(filepath.Join(p, "otp"), []byte("not-a-real-password"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := mk("ctrlz-otp.abc123"), mk("ctrlz-bootstrap.zzz999")
	other := mk("ctrlz-something")
	link := filepath.Join(r.run, "ctrlz-otp.link")
	if err := os.Symlink(r.outside, link); err != nil {
		t.Skip("no links here")
	}
	n, err := r.a.SweepRun()
	if err != nil || n != 2 {
		t.Fatalf("removed %d, %v", n, err)
	}
	if exists(a) || exists(b) {
		t.Error("a run directory was left")
	}
	for _, p := range []string{other, link, filepath.Join(r.outside, "victim")} {
		if !exists(p) {
			t.Errorf("%s was removed", p)
		}
	}
}

// Clean: the reap comes first; when it fails sweep (b) is skipped and one warning says so, sweep (a) still runs; a refused drop skips sweep
// (a) with a warning for every command, not only a reset (AV3-5); no failure changes anything but the warnings.
func TestCleanOrderAndWhatAFailedReapSkips(t *testing.T) {
	for _, c := range []struct {
		name      string
		reapFails bool
		looseDrop bool
		wantRun   bool // the run directory is gone
		wantDrop  bool // the old file is gone
		warnings  int
	}{
		{"all good", false, false, true, true, 0},
		{"the reap fails", true, false, false, true, 1},
		{"a refused drop", false, true, true, false, 1},
		{"both", true, true, false, false, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newOTPRig(t)
			if err := r.a.Prepare(true); err != nil {
				t.Fatal(err)
			}
			old := r.put(t, "reset-password-x", 30*time.Hour)
			dir := filepath.Join(r.run, "ctrlz-otp.k1")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if c.reapFails {
				r.comp.errs = map[string]error{"admin-reap": &ExitError{Name: "sh", Code: 2}}
			}
			if c.looseDrop {
				_ = os.Chmod(r.drop, 0o755)
			}
			var warns []string
			r.a.Clean(context.Background(), func(s string) { warns = append(warns, s) })
			if len(r.comp.calls) != 1 || r.comp.calls[0][0] != "admin-reap" {
				t.Fatalf("calls %v", r.comp.calls)
			}
			if gone := !exists(dir); gone != c.wantRun {
				t.Errorf("run directory gone: %v, want %v", gone, c.wantRun)
			}
			if gone := !exists(old); gone != c.wantDrop {
				t.Errorf("old file gone: %v, want %v", gone, c.wantDrop)
			}
			if len(warns) != c.warnings {
				t.Errorf("warnings %q, want %d", warns, c.warnings)
			}
			for _, w := range warns {
				if strings.Contains(w, "reset-password-x") || strings.Contains(w, r.run) {
					t.Errorf("a warning names a file or a path: %q", w)
				}
			}
		})
	}
}

// A drop that is a link: no file is removed anywhere, whichever command runs the sweep.
func TestCleanWithALinkAsTheDropRemovesNothing(t *testing.T) {
	r := newOTPRig(t)
	if err := os.MkdirAll(filepath.Dir(r.drop), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(r.outside, "old-victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := r.now.Add(-100 * time.Hour)
	_ = os.Chtimes(victim, at, at)
	if err := os.Symlink(r.outside, r.drop); err != nil {
		t.Skip("no links here")
	}
	var warns []string
	r.a.Clean(context.Background(), func(s string) { warns = append(warns, s) })
	if !exists(victim) || !exists(filepath.Join(r.outside, "victim")) {
		t.Fatal("a file outside the drop was removed through a link")
	}
	if len(warns) != 1 {
		t.Errorf("warnings %q", warns)
	}
}

// The doctor row and the status line: counts and ages and no file name, and the three files of /etc that a killed install step 7 may
// leave are counted (AV3-3).
func TestDetailCountsAndNamesNoRunFile(t *testing.T) {
	r := newOTPRig(t)
	if got := r.a.Detail(); got != "no one-time password files" {
		t.Fatalf("an empty host: %q", got)
	}
	if err := r.a.Prepare(true); err != nil {
		t.Fatal(err)
	}
	r.put(t, "reset-password-SECRETNAME-1", 3*time.Hour)
	r.put(t, "reset-totp-SECRETNAME-2", time.Hour)
	if err := os.MkdirAll(filepath.Join(r.run, "ctrlz-otp.q1"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		age  time.Duration
	}{{"bootstrap-password", 30 * time.Hour}, {"bootstrap-password.new", 3 * time.Hour}, {"bootstrap-password.interrupted", 5 * time.Minute}} {
		p := filepath.Join(r.etc, c.name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := r.now.Add(-c.age)
		_ = os.Chtimes(p, at, at)
	}
	got := r.a.Detail()
	for _, want := range []string{"2 files in " + r.drop + ", the oldest 3 h", "1 run directory left in " + r.run,
		filepath.Join(r.etc, "bootstrap-password") + " present, 30 h old",
		filepath.Join(r.etc, "bootstrap-password.new") + " present, 3 h old",
		filepath.Join(r.etc, "bootstrap-password.interrupted") + " present, under 1 h old"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "SECRETNAME") || strings.Contains(got, "ctrlz-otp.q1") {
		t.Errorf("the detail names a file a run made: %q", got)
	}
}

// The row of doctor is always OK, with the detail above.
func TestDoctorRowAdminOTPIsAlwaysOK(t *testing.T) {
	r := newDoctorRig(t)
	for _, c := range Doctor(context.Background(), r.env) {
		if c.Name != "admin-otp" {
			continue
		}
		if !c.OK || c.Detail != "no one-time password files" {
			t.Fatalf("%+v", c)
		}
		return
	}
	t.Fatal("no admin-otp row")
}
