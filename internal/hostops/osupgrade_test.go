package hostops

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// shRunner stands for the host the os upgrade talks to: the script of the set, dpkg-query, dpkg's version order and systemd. It records
// every call, and looks at the stage when the script is called, which is when the script would read it.
type shRunner struct {
	calls   [][]string
	scripts [][]string
	// ctxErr is the state of the context each script call got, looked at when the script has "run".
	ctxErr []error
	out    string
	err    error
	staged map[string]string
	// during runs while the script "runs".
	during func()
	// pkgs is the answer of dpkg-query, older the pairs "have want" that dpkg orders as older.
	pkgs  string
	older map[string]bool
	// panel is the word systemctl is-active prints; startErr is the answer of systemctl start.
	panel    string
	startErr error
	// containers is the answer of `host-compose.sh health`, since that of systemctl show, and showErr its failure.
	containers, since string
	showErr           error
}

func (r *shRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	switch {
	case name == "dpkg-query":
		return []byte(r.pkgs), nil
	case name == "systemctl" && args[0] == "is-active":
		if r.panel == "" || r.panel == "inactive" {
			return []byte("inactive\n"), &ExitError{Name: name, Code: 3}
		}
		return []byte(r.panel + "\n"), nil
	case name == "systemctl" && args[0] == "show":
		if r.showErr != nil {
			return nil, r.showErr
		}
		return []byte(r.since + "\n"), nil
	case name == "sh" && len(args) == 2 && args[1] == "health":
		return []byte(r.containers), nil
	case name == "systemctl" && args[0] == "start":
		if r.startErr == nil {
			r.panel = "active"
		}
		return nil, r.startErr
	case name == "sh" && args[0] == "-c":
		if r.older[args[len(args)-2]+" "+args[len(args)-1]] {
			return nil, nil
		}
		return nil, &ExitError{Name: name, Code: 1}
	}
	r.scripts = append(r.scripts, append([]string{name}, args...))
	// Only the installer takes a stage, as its fourth argument; the other callers of this runner start programs with fewer.
	if len(args) == 4 {
		r.staged = map[string]string{}
		_ = filepath.WalkDir(args[3], func(p string, d os.DirEntry, _ error) error {
			if d != nil && !d.IsDir() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(args[3], p)
				r.staged[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
	}
	if r.during != nil {
		r.during()
	}
	// Sampled after `during`, which is where a test ends the command: sampled before it, no context could be seen to be cancelled.
	r.ctxErr = append(r.ctxErr, ctx.Err())
	return []byte(r.out), r.err
}

func (r *shRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// did says whether a call with these words was made.
func (r *shRunner) did(words ...string) bool {
	for _, c := range r.calls {
		if strings.Join(c, " ") == strings.Join(words, " ") {
			return true
		}
	}
	return false
}

type osKit struct {
	k     *installKit
	trust string
	state string
	run   *shRunner
	out   *bytes.Buffer
}

func newOSKit(t *testing.T, osDebs uint64) *osKit {
	t.Helper()
	k := newInstallKit(t)
	d := t.TempDir()
	o := &osKit{k: k, trust: filepath.Join(d, "trust"), state: filepath.Join(d, "state"), run: &shRunner{}, out: &bytes.Buffer{}}
	if err := os.MkdirAll(o.trust, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.trust, trust.RootFile), k.rootBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.Panel = "26.12.0"; v.OSDebs = osDebs }); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *osKit) cfg(archive string) OSUpgradeConfig {
	return OSUpgradeConfig{Archive: archive, TrustDir: o.trust, StateDir: o.state, Now: func() time.Time { return installNow }, Run: o.run, Out: o.out}
}

// miniDeb is the smallest .deb the builder reads: the ar magic, a debian-binary, a control.tar with one file and an empty data.tar.
func miniDeb(t *testing.T, pkg string) string { return miniDebAt(t, pkg, "1") }

// miniDebAt is miniDeb at a version.
func miniDebAt(t *testing.T, pkg, version string) string {
	t.Helper()
	tarOf := func(files map[string]string) []byte {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for n, c := range files {
			if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(c)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	member := func(name string, body []byte) {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(body))
		b.Write(body)
		if len(body)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar", tarOf(map[string]string{"./control": "Package: " + pkg + "\nVersion: " + version + "\nArchitecture: amd64\nDescription: x\n"}))
	member("data.tar", tarOf(nil))
	return b.String()
}

func osSet(t *testing.T) map[string]string {
	return map[string]string{"apply-debs.sh": "#!/bin/sh\n", "packages.txt": "curl\n", "debs/curl_1_amd64.deb": miniDeb(t, "curl")}
}

func (o *osKit) archive(t *testing.T, files map[string]string, ago time.Duration) (string, uint64) {
	t.Helper()
	return o.k.kindArchiveAt(t, signv1.Kind_KIND_OS_DEBS, files, installNow.Add(-ago), 1), manifest.VersionNumber(installNow.Add(-ago).Unix())
}

func (o *osKit) versions(t *testing.T) trust.Versions {
	t.Helper()
	v, err := trust.ReadVersions(o.trust)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (o *osKit) stageLeft(t *testing.T) []string {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Join(o.state, "os"))
	var n []string
	for _, e := range ents {
		n = append(n, e.Name())
	}
	return n
}

// `ctrlz os upgrade` (p7-admin-ops 10.9 item 10): the set is read through ReadArchive for kind os_debs, staged, run with the script of
// the set, and only a success raises os_debs.
func TestOSUpgrade(t *testing.T) {
	ctx := context.Background()

	t.Run("installs the set and records the reboot", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		o.run.out = "ctrlz-install: os packages applied\nctrlz-install: reboot_required\n"
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || !res.Done || !res.RebootRequired || res.Version != ver {
			t.Fatalf("result %+v, err %v", res, err)
		}
		v := o.versions(t)
		if v.OSDebs != ver || !v.RebootRequired || v.Panel != "26.12.0" {
			t.Errorf("versions.json = %+v", v)
		}
		// Mutation: running the script from the release tree, or without the stage, or with --repair unasked, changes these arguments.
		if len(o.run.scripts) != 1 || len(o.run.scripts[0]) != 5 || o.run.scripts[0][0] != "sh" || o.run.scripts[0][2] != "os" || o.run.scripts[0][3] != "--stage" ||
			filepath.Base(o.run.scripts[0][1]) != "apply-debs.sh" || filepath.Dir(o.run.scripts[0][1]) != o.run.scripts[0][4] {
			t.Errorf("the call was %v", o.run.scripts)
		}
		if !strings.Contains(o.out.String(), "ctrlz-install: os packages applied") {
			t.Errorf("the script's own lines are not shown: %q", o.out.String())
		}
		// A panel that was not running is not started: an operator who stopped it keeps it stopped.
		if o.run.did("systemctl", "start", "ctrlz-panel.service") {
			t.Error("a stopped panel was started")
		}
		for _, f := range []string{"apply-debs.sh", "packages.txt", "debs/curl_1_amd64.deb"} {
			if o.run.staged[f] == "" {
				t.Errorf("%s was not staged for the script", f)
			}
		}
		if left := o.stageLeft(t); len(left) != 0 {
			t.Errorf("the stage was not removed: %v", left)
		}
	})

	t.Run("no reboot line, no flag", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch, _ := o.archive(t, osSet(t), 2*time.Hour)
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || res.RebootRequired || o.versions(t).RebootRequired {
			t.Fatalf("result %+v, err %v, versions %+v", res, err, o.versions(t))
		}
	})

	t.Run("the same version is nothing to do", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver }); err != nil {
			t.Fatal(err)
		}
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || res.Done || len(o.run.scripts) != 0 {
			t.Fatalf("result %+v, err %v, calls %v", res, err, o.run.calls)
		}
		if left := o.stageLeft(t); len(left) != 0 {
			t.Errorf("a stage was left: %v", left)
		}
	})

	t.Run("an older set is refused", func(t *testing.T) {
		// Mutation: passing 0 as `highest` installs it.
		o := newOSKit(t, 0)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver + 1 }); err != nil {
			t.Fatal(err)
		}
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil || len(o.run.scripts) != 0 {
			t.Fatalf("an older set: %v, calls %v", err, o.run.calls)
		}
	})

	// 7.3: the copy of a set that did not install stays, for the commands the script printed, and no number moves. Mutation: removing
	// the copy on every exit, as before, or raising os_debs.
	t.Run("a failing script keeps the copy and changes no version", func(t *testing.T) {
		o := newOSKit(t, 5)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		o.run.err = &ExitError{Name: "sh", Code: 1}
		o.run.out = "ctrlz-install: reboot_required\n"
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil {
			t.Fatal("a failing script was a success")
		}
		if v := o.versions(t); v.OSDebs != 5 || v.RebootRequired {
			t.Errorf("versions.json = %+v after a failure", v)
		}
		if left := o.stageLeft(t); len(left) != 1 || left[0] != fmt.Sprint(ver) {
			t.Errorf("the copy was not kept: %v", left)
		}
		if b, err := os.ReadFile(filepath.Join(o.state, "os", fmt.Sprint(ver), "debs", "curl_1_amd64.deb")); err != nil || len(b) == 0 {
			t.Errorf("the kept copy lacks a package: %v", err)
		}
		// 7.3 item 5: the same file again reaches the script and, when it installs, takes the copy with it. Mutation: taking the
		// kept directory for an installed set.
		o.run.err = nil
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || !res.Done || len(o.run.scripts) != 2 || o.versions(t).OSDebs != ver {
			t.Fatalf("the second run: %+v %v, script runs %d", res, err, len(o.run.scripts))
		}
		if left := o.stageLeft(t); len(left) != 0 {
			t.Errorf("a good run left %v", left)
		}
	})

	t.Run("a file outside the three names is refused whole", func(t *testing.T) {
		o := newOSKit(t, 0)
		files := osSet(t)
		files["evil.sh"] = "x"
		arch, _ := o.archive(t, files, 2*time.Hour)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); !errors.Is(err, errOSSetFile) || len(o.run.scripts) != 0 {
			t.Fatalf("an extra file: %v, calls %v", err, o.run.calls)
		}
	})

	t.Run("another kind is refused", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch := o.k.releaseArchiveAt(t, osSet(t), installNow.Add(-time.Hour), 1)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil || len(o.run.scripts) != 0 {
			t.Fatalf("a panel release as an os set: %v", err)
		}
	})

	// What a failed run of another set kept stays until a verified set takes its place: the printed commands name its files.
	// Mutation: clearing the directory before the file is read, as before.
	t.Run("an earlier copy goes only once a new set has verified", func(t *testing.T) {
		o := newOSKit(t, 0)
		old := filepath.Join(o.state, "os", "123")
		if err := os.MkdirAll(old, 0o700); err != nil {
			t.Fatal(err)
		}
		bad := osSet(t)
		bad["evil.sh"] = "x"
		arch, _ := o.archive(t, bad, 3*time.Hour)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil {
			t.Fatal("a bad set installed")
		}
		if left := o.stageLeft(t); len(left) != 1 || left[0] != "123" {
			t.Fatalf("after a refused file the earlier copy is %v", left)
		}
		arch, _ = o.archive(t, osSet(t), 2*time.Hour)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(old); err == nil {
			t.Error("the copy of an earlier set is still there")
		}
	})

	// What a cut run left half made goes; a copy set aside for one that never took its name comes back. Mutation: dropping either case
	// of sweepOSCopies.
	t.Run("what a cut run left half made is cleared", func(t *testing.T) {
		o := newOSKit(t, 0)
		base := filepath.Join(o.state, "os")
		for _, d := range []string{".new-1", ".unpack-1", ".old-7", ".old-8", "8"} {
			if err := os.MkdirAll(filepath.Join(base, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		bad := osSet(t)
		bad["evil.sh"] = "x"
		arch, _ := o.archive(t, bad, 2*time.Hour)
		_, _ = OSUpgrade(ctx, o.cfg(arch))
		if got := strings.Join(o.stageLeft(t), " "); got != "7 8" {
			t.Errorf("left %q, want the copy set aside back as 7, and 8", got)
		}
	})
}

// Each code of the script is the command's exit code with the words of the nodes, a closed word on the run row, the copy kept and no
// version raised; --repair goes to the script. Mutations: losing a code, naming the command without --repair where dpkg is unfinished,
// naming it with --repair after 11 or 12 of a plain run, recording "failed" for a class, or not passing the flag.
func TestOSUpgradeFailuresCarryTheCodeAndTheWords(t *testing.T) {
	const plain, repair = "sudo ctrlz os upgrade ", " --repair"
	for _, c := range []struct {
		code       int
		repair     bool
		word       string
		says       []string
		withRepair bool // the command named to run again has --repair
	}{
		{10, false, "os_interrupted", []string{"dpkg was interrupted before this run"}, true},
		{10, true, "os_interrupted", []string{"the repair could not finish"}, true},
		{11, false, "os_held", []string{"a package of the set is held"}, false},
		{11, true, "os_held", []string{"a package of the set is held"}, true},
		{12, false, "os_missing", []string{"does not have"}, false},
		{12, true, "os_missing", []string{"does not have"}, true},
		{14, false, "os_script_failed", []string{"a maintainer script failed"}, true},
		{15, false, "os_unfinished", []string{"did not finish"}, true},
		{13, false, "os_host_newer", []string{"Take a set built after"}, false},
		{1, false, "failed", []string{"the install of the packages failed"}, false},
	} {
		t.Run(fmt.Sprintf("%d repair=%v", c.code, c.repair), func(t *testing.T) {
			o := newOSKit(t, 0)
			arch, ver := o.archive(t, osSet(t), 2*time.Hour)
			o.run.err = &ExitError{Name: "sh", Code: c.code}
			rec := &fakeRec{}
			cfg := o.cfg(arch)
			cfg.Rec, cfg.Repair = rec, c.repair
			_, err := OSUpgrade(context.Background(), cfg)
			if err == nil {
				t.Fatal("a success")
			}
			var x *OSError
			switch {
			case c.code == 1:
				if errors.As(err, &x) {
					t.Errorf("exit 1 has a code of its own: %d", x.Code)
				}
			case !errors.As(err, &x) || x.Code != c.code:
				t.Errorf("error %v, want code %d", err, c.code)
			}
			for _, want := range c.says {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the words lack %q: %q", want, err)
				}
			}
			if c.code != 13 && c.code != 1 {
				cmd := plain + shellWord(arch)
				if c.withRepair {
					cmd += repair
				}
				if !strings.HasSuffix(err.Error(), cmd) {
					t.Errorf("the words end %q, want the command %q", err, cmd)
				}
			}
			args := o.run.scripts[0]
			if got := args[len(args)-1] == "--repair"; got != c.repair {
				t.Errorf("the script was run with %v", args)
			}
			if rec.runs[len(rec.runs)-1].Detail["error"] != c.word {
				t.Errorf("the run row says %v, want %s", rec.runs[len(rec.runs)-1].Detail["error"], c.word)
			}
			if o.versions(t).OSDebs != 0 || len(rec.notes) != 0 {
				t.Errorf("os_debs %d, notes %v", o.versions(t).OSDebs, rec.notes)
			}
			if left := o.stageLeft(t); len(left) != 1 || left[0] != fmt.Sprint(ver) {
				t.Errorf("kept %v", left)
			}
		})
	}
}

// --repair on the set that is installed runs the script again, which then mends what a later cut left. Mutation: answering "installed
// already" before the flag is looked at.
func TestOSUpgradeRepairRunsAnInstalledSet(t *testing.T) {
	o := newOSKit(t, 0)
	arch, ver := o.archive(t, osSet(t), 2*time.Hour)
	if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver }); err != nil {
		t.Fatal(err)
	}
	cfg := o.cfg(arch)
	cfg.Repair = true
	res, err := OSUpgrade(context.Background(), cfg)
	if err != nil || !res.Done || len(o.run.scripts) != 1 || o.run.scripts[0][len(o.run.scripts[0])-1] != "--repair" {
		t.Fatalf("%+v %v %v", res, err, o.run.scripts)
	}
}

// The copies are replaced only when no apt or dpkg holds the package lock: the one of an unfinished run may be reading them. Mutation:
// replacing before the wait, or running over a lock that stays held.
func TestOSUpgradeWaitsForThePackageLock(t *testing.T) {
	ctx := context.Background()
	o := newOSKit(t, 0)
	arch, _ := o.archive(t, osSet(t), 2*time.Hour)
	old := filepath.Join(o.state, "os", "123")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := o.cfg(arch)
	looks := 0
	cfg.DpkgBusy = func() (bool, error) {
		looks++
		if _, err := os.Lstat(old); err != nil {
			t.Error("a copy went while the lock was held")
		}
		return true, nil
	}
	cfg.DpkgWait, cfg.Sleep = 3*time.Second, func(time.Duration) {}
	if _, err := OSUpgrade(ctx, cfg); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("a lock that stays held: %v", err)
	}
	if looks != 4 || len(o.run.scripts) != 0 || strings.Join(o.stageLeft(t), " ") != "123" {
		t.Errorf("looks %d, scripts %v, left %v", looks, o.run.scripts, o.stageLeft(t))
	}

	o = newOSKit(t, 0)
	arch, _ = o.archive(t, osSet(t), 2*time.Hour)
	cfg = o.cfg(arch)
	looks = 0
	cfg.DpkgBusy = func() (bool, error) { looks++; return looks < 3, nil }
	cfg.Sleep = func(time.Duration) {}
	if _, err := OSUpgrade(ctx, cfg); err != nil || looks != 3 || len(o.run.scripts) != 1 {
		t.Fatalf("a lock that is let go: %v, looks %d", err, looks)
	}
}

// A set that moves Docker is asked about before anything changes; the question names the packages and versions. Mutations: not reading
// the set's packages, asking after the copy took its name, taking a newer host's Docker for a move, or going on when nobody can be asked.
func TestOSUpgradeAsksBeforeItMovesDocker(t *testing.T) {
	ctx := context.Background()
	files := func(t *testing.T) map[string]string {
		f := osSet(t)
		f["debs/docker-ce_2_amd64.deb"] = miniDebAt(t, "docker-ce", "2")
		f["debs/docker-ce-cli_2_amd64.deb"] = miniDebAt(t, "docker-ce-cli", "2")
		return f
	}
	newKit := func(t *testing.T) (*osKit, OSUpgradeConfig) {
		o := newOSKit(t, 0)
		o.run.pkgs = "installed docker-ce 1\ninstalled docker-ce-cli 1\ninstalled curl 0\n"
		o.run.older = map[string]bool{"1 2": true}
		arch, _ := o.archive(t, files(t), 2*time.Hour)
		return o, o.cfg(arch)
	}

	declined := errors.New("no")
	o, cfg := newKit(t)
	var asked []OSPlan
	cfg.Approve = func(p OSPlan) error {
		asked = append(asked, p)
		if left := o.stageLeft(t); len(left) != 1 || !strings.HasPrefix(left[0], ".new-") {
			t.Errorf("asked after the copy took its name: %v", left)
		}
		return declined
	}
	if _, err := OSUpgrade(ctx, cfg); !errors.Is(err, declined) {
		t.Fatalf("a declined question: %v", err)
	}
	if len(asked) != 1 || len(asked[0].Docker) != 1 || asked[0].Docker[0] != (OSDockerMove{"docker-ce", "1", "2"}) {
		t.Fatalf("asked %+v", asked)
	}
	if len(o.run.scripts) != 0 || len(o.stageLeft(t)) != 0 || o.versions(t).OSDebs != 0 {
		t.Errorf("a declined run changed the host: %v %v", o.run.scripts, o.stageLeft(t))
	}

	o, cfg = newKit(t)
	cfg.Approve = nil
	if _, err := OSUpgrade(ctx, cfg); err == nil || len(o.run.scripts) != 0 {
		t.Fatalf("Docker moved with nobody asked: %v", err)
	}

	// A host that is newer than the set keeps its Docker, so nothing is to say.
	o, cfg = newKit(t)
	o.run.older = nil
	cfg.Approve = func(p OSPlan) error {
		if len(p.Docker) != 0 {
			t.Errorf("a move for a host that is not older: %+v", p.Docker)
		}
		return nil
	}
	if _, err := OSUpgrade(ctx, cfg); err != nil {
		t.Fatal(err)
	}

	// A repair configures a Docker package dpkg left unfinished, and that restarts the daemon whether or not the set holds it.
	o, cfg = newKit(t)
	o.run.pkgs = "half-configured containerd.io 3\n"
	cfg.Repair = true
	var got []OSDockerMove
	cfg.Approve = func(p OSPlan) error { got = p.Docker; return nil }
	if _, err := OSUpgrade(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (OSDockerMove{"containerd.io", "3", "3"}) {
		t.Errorf("a repair over an unfinished containerd.io: %+v", got)
	}
}

// The panel that was up when the run began is started after the script, whatever the script said, and before the record goes through
// it; a panel that does not come back is said, and a note keeps the start for the next run when this one is killed. Mutations: starting
// it only after a success, not at all, or forgetting it over a kill.
func TestOSUpgradeBringsThePanelBack(t *testing.T) {
	ctx := context.Background()
	for _, fail := range []bool{false, true} {
		o := newOSKit(t, 0)
		arch, _ := o.archive(t, osSet(t), 2*time.Hour)
		o.run.panel = "active"
		o.run.during = func() { o.run.panel = "inactive" } // the Docker restart took the unit down
		if fail {
			o.run.err = &ExitError{Name: "sh", Code: 14}
		}
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if (err != nil) != fail || res.StackDown {
			t.Fatalf("fail=%v: %+v %v", fail, res, err)
		}
		if !o.run.did("systemctl", "start", "ctrlz-panel.service") {
			t.Errorf("fail=%v: the panel was not started: %v", fail, o.run.calls)
		}
		if _, err := os.Lstat(filepath.Join(o.state, osStackNote)); err == nil {
			t.Errorf("fail=%v: the note stays after the start", fail)
		}
	}

	o := newOSKit(t, 0)
	arch, _ := o.archive(t, osSet(t), 2*time.Hour)
	o.run.panel = "active"
	o.run.during = func() { o.run.panel = "inactive" }
	o.run.startErr = &ExitError{Name: "systemctl", Code: 1}
	res, err := OSUpgrade(ctx, o.cfg(arch))
	if err != nil || !res.Done || !res.StackDown {
		t.Fatalf("a panel that does not start: %+v %v", res, err)
	}
	if _, err := os.Lstat(filepath.Join(o.state, osStackNote)); err != nil {
		t.Fatal("the note went although the panel is down")
	}
	// The next run, here one with nothing to do, starts it.
	o.run.startErr, o.run.calls = nil, nil
	if _, err := OSUpgrade(ctx, o.cfg(arch)); err != nil || !o.run.did("systemctl", "start", "ctrlz-panel.service") {
		t.Errorf("the next run: %v, calls %v", err, o.run.calls)
	}
}

// dockerSet is a set that moves Docker on a host whose docker-ce is older.
func (o *osKit) dockerSet(t *testing.T) (string, uint64) {
	t.Helper()
	f := osSet(t)
	f["debs/docker-ce_2_amd64.deb"] = miniDebAt(t, "docker-ce", "2")
	o.run.pkgs = "installed docker-ce 1\n"
	o.run.older = map[string]bool{"1 2": true}
	return o.archive(t, f, 2*time.Hour)
}

// After an install or a restore the unit is enabled and not started until the next boot, while the stack runs: a Docker update must
// start the panel there too. Mutations: judging "up" by the unit alone, or asking the containers to no purpose.
func TestOSUpgradeStartsAStackWhoseUnitIsNotActive(t *testing.T) {
	ctx := context.Background()
	o := newOSKit(t, 0)
	arch, _ := o.dockerSet(t)
	o.run.containers = "api running healthy 0\nmigrate exited  0\n"
	cfg := o.cfg(arch)
	cfg.Approve = func(OSPlan) error { return nil }
	if res, err := OSUpgrade(ctx, cfg); err != nil || res.StackDown {
		t.Fatalf("%+v %v", res, err)
	}
	if !o.run.did("systemctl", "start", "ctrlz-panel.service") {
		t.Errorf("a running stack with an inactive unit was not started: %v", o.run.calls)
	}

	// A paused stack and one that restarts in a loop run too. Mutation: counting only "running".
	for _, state := range []string{"paused", "restarting"} {
		o = newOSKit(t, 0)
		arch, _ = o.dockerSet(t)
		o.run.containers = "api " + state + "  0\n"
		cfg = o.cfg(arch)
		cfg.Approve = func(OSPlan) error { return nil }
		if _, err := OSUpgrade(ctx, cfg); err != nil || !o.run.did("systemctl", "start", "ctrlz-panel.service") {
			t.Errorf("a %s stack with an inactive unit: %v, calls %v", state, err, o.run.calls)
		}
	}

	// Stopped containers are a stopped panel.
	o = newOSKit(t, 0)
	arch, _ = o.dockerSet(t)
	o.run.containers = "api exited  0\n"
	cfg = o.cfg(arch)
	cfg.Approve = func(OSPlan) error { return nil }
	if _, err := OSUpgrade(ctx, cfg); err != nil || o.run.did("systemctl", "start", "ctrlz-panel.service") {
		t.Errorf("a stopped panel: %v, calls %v", err, o.run.calls)
	}
}

// Without the note a killed Docker update would leave nothing to go by, so it does not start. Mutation: going on after the failed write,
// or writing a note with the empty time of a failed `systemctl show`.
func TestOSUpgradeDoesNotMoveDockerWithoutItsNote(t *testing.T) {
	ctx := context.Background()
	for _, moves := range []bool{true, false} {
		o := newOSKit(t, 0)
		var arch string
		if moves {
			arch, _ = o.dockerSet(t)
		} else {
			arch, _ = o.archive(t, osSet(t), 2*time.Hour)
		}
		// A directory that is not empty stands where the note goes: it can be neither removed nor replaced.
		if err := os.MkdirAll(filepath.Join(o.state, osStackNote, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		o.run.panel = "active"
		o.run.during = func() { o.run.panel = "inactive" }
		cfg := o.cfg(arch)
		cfg.Approve = func(OSPlan) error { return nil }
		_, err := OSUpgrade(ctx, cfg)
		if moves && (err == nil || len(o.run.scripts) != 0) {
			t.Errorf("a Docker update without its note: %v, scripts %v", err, o.run.scripts)
		}
		// Any other set runs, and the panel is started by what the run saw, not by the file.
		if !moves && (err != nil || !o.run.did("systemctl", "start", "ctrlz-panel.service")) {
			t.Errorf("another set: %v, calls %v", err, o.run.calls)
		}
	}
}

// A note made without systemd's word of the unit would be dropped as stale by the run after it, so none is written: a Docker set then
// does not run, and another one runs and says so. Mutation: ignoring the error of `systemctl show`.
func TestOSUpgradeWritesNoNoteWithoutSystemdsWord(t *testing.T) {
	for _, moves := range []bool{true, false} {
		o := newOSKit(t, 0)
		var arch string
		if moves {
			arch, _ = o.dockerSet(t)
		} else {
			arch, _ = o.archive(t, osSet(t), 2*time.Hour)
		}
		o.run.panel = "active"
		o.run.during = func() { o.run.panel = "inactive" }
		o.run.showErr = &ExitError{Name: "systemctl", Code: 1}
		// The note stays only where the start fails, which is where a bad one would be seen.
		o.run.startErr = &ExitError{Name: "systemctl", Code: 1}
		cfg := o.cfg(arch)
		cfg.Approve = func(OSPlan) error { return nil }
		res, err := OSUpgrade(context.Background(), cfg)
		if moves && (err == nil || len(o.run.scripts) != 0) {
			t.Errorf("a Docker update without its note: %v, scripts %v", err, o.run.scripts)
		}
		if !moves && (err != nil || !res.StackDown || !strings.Contains(o.out.String(), "it could not be noted")) {
			t.Errorf("another set: %+v %v: %s", res, err, o.out)
		}
		if _, err := os.Lstat(filepath.Join(o.state, osStackNote)); err == nil {
			t.Errorf("moves=%v: a note was written", moves)
		}
	}
}

// A run that moves Docker and finds the panel down starts nothing, since somebody may have stopped it, and says how to: after a power cut
// Docker or the unit may have failed at boot, and `--repair` mends the packages only. Mutations: saying nothing, saying it of a panel
// that runs or of a set that leaves Docker alone, or starting the panel.
func TestOSUpgradeSaysThatThePanelIsDown(t *testing.T) {
	const said = "the panel is not running, and this command did not start it"
	failed := &ExitError{Name: "sh", Code: 14}
	for _, c := range []struct {
		name   string
		docker bool
		change func(o *osKit, cfg *OSUpgradeConfig)
		says   bool
	}{
		{"down", true, func(*osKit, *OSUpgradeConfig) {}, true},
		{"down, and the script fails", true, func(o *osKit, _ *OSUpgradeConfig) { o.run.err = failed }, true},
		{"down, a repair of Docker", true, func(o *osKit, cfg *OSUpgradeConfig) { o.run.pkgs, cfg.Repair = "half-configured docker-ce 2\n", true }, true},
		{"the unit came up meanwhile", true, func(o *osKit, _ *OSUpgradeConfig) { o.run.during = func() { o.run.panel = "active" } }, false},
		{"containers came up meanwhile", true, func(o *osKit, _ *OSUpgradeConfig) {
			o.run.during = func() { o.run.containers = "api running healthy 0\n" }
		}, false},
		{"the command started it", true, func(o *osKit, _ *OSUpgradeConfig) { o.run.panel = "active" }, false},
		{"a set that leaves Docker alone", false, func(*osKit, *OSUpgradeConfig) {}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := newOSKit(t, 0)
			var arch string
			if c.docker {
				arch, _ = o.dockerSet(t)
			} else {
				arch, _ = o.archive(t, osSet(t), 2*time.Hour)
			}
			cfg := o.cfg(arch)
			cfg.Approve = func(OSPlan) error { return nil }
			c.change(o, &cfg)
			wasUp := o.run.panel == "active"
			if _, err := OSUpgrade(context.Background(), cfg); (err != nil) != (o.run.err != nil) || len(o.run.scripts) != 1 {
				t.Fatalf("%v, scripts %v", err, o.run.scripts)
			}
			got := strings.Contains(o.out.String(), said) && strings.Contains(o.out.String(), "sudo systemctl restart ctrlz-panel.service")
			if got != c.says {
				t.Errorf("said %v, want %v: %s", got, c.says, o.out)
			}
			if !wasUp && o.run.did("systemctl", "start", "ctrlz-panel.service") {
				t.Errorf("a panel that was down was started: %v", o.run.calls)
			}
		})
	}
}

// The note of an earlier run starts the panel only while it holds. Mutations: ignoring the boot, the unit's last start, an open
// upgrade or the package lock, starting before the file has verified, or reading a failed `systemctl show` as a time.
func TestOSUpgradeStartsThePanelForAnEarlierRunOnlyWhileItHolds(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		change func(o *osKit, cfg *OSUpgradeConfig)
		starts bool
		kept   bool
	}{
		{"the same boot", func(*osKit, *OSUpgradeConfig) {}, true, false},
		{"another boot", func(_ *osKit, cfg *OSUpgradeConfig) { cfg.BootID = func() string { return "b2" } }, false, false},
		{"the unit was started since", func(o *osKit, _ *OSUpgradeConfig) { o.run.since = "200" }, false, false},
		{"an upgrade is open", func(_ *osKit, cfg *OSUpgradeConfig) { cfg.UpgradeOpen = func() error { return errors.New("open") } }, false, true},
		{"the file does not verify", func(_ *osKit, cfg *OSUpgradeConfig) { cfg.Archive += ".gone" }, false, true},
		{"systemd does not say", func(o *osKit, _ *OSUpgradeConfig) { o.run.showErr = &ExitError{Name: "systemctl", Code: 1} }, false, true},
	} {
		for _, installed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s installed=%v", c.name, installed), func(t *testing.T) {
				o := newOSKit(t, 0)
				arch, ver := o.archive(t, osSet(t), 2*time.Hour)
				if installed {
					if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver }); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.MkdirAll(o.state, 0o700); err != nil {
					t.Fatal(err)
				}
				note := filepath.Join(o.state, osStackNote)
				if err := os.WriteFile(note, []byte("b1\n100\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				o.run.since = "100"
				cfg := o.cfg(arch)
				cfg.BootID = func() string { return "b1" }
				c.change(o, &cfg)
				_, _ = OSUpgrade(ctx, cfg)
				if got := o.run.did("systemctl", "start", "ctrlz-panel.service"); got != c.starts {
					t.Errorf("started %v, want %v: %v", got, c.starts, o.run.calls)
				}
				if _, err := os.Lstat(note); (err == nil) != c.kept {
					t.Errorf("the note is kept %v, want %v", err == nil, c.kept)
				}
			})
		}
	}

	// The apt of a killed run may still hold the lock and be about to restart Docker: the start waits for it. A start that fails then
	// is told in the result, also when there is nothing to install.
	o := newOSKit(t, 0)
	arch, ver := o.archive(t, osSet(t), 2*time.Hour)
	if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver }); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(o.state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.state, osStackNote), []byte("b1\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.run.startErr = &ExitError{Name: "systemctl", Code: 1}
	cfg := o.cfg(arch)
	cfg.BootID = func() string { return "b1" }
	looks := 0
	cfg.DpkgBusy = func() (bool, error) {
		looks++
		if o.run.did("systemctl", "start", "ctrlz-panel.service") {
			t.Error("started before the lock was free")
		}
		return looks < 3, nil
	}
	cfg.Sleep = func(time.Duration) {}
	if res, err := OSUpgrade(ctx, cfg); err != nil || !res.StackDown || looks != 3 {
		t.Fatalf("%+v %v, looks %d", res, err, looks)
	}
}

// The first look at Docker may read dpkg in the middle of another run's transaction. Mutation: judging once, before the lock is free.
func TestOSUpgradeAsksAgainAfterTheLock(t *testing.T) {
	o := newOSKit(t, 0)
	arch, _ := o.dockerSet(t)
	o.run.pkgs = "unpacked docker-ce 1\n"
	cfg := o.cfg(arch)
	cfg.DpkgBusy = func() (bool, error) { o.run.pkgs = "installed docker-ce 1\n"; return false, nil }
	declined := errors.New("no")
	var asked []OSPlan
	cfg.Approve = func(p OSPlan) error {
		asked = append(asked, p)
		if len(p.Docker) > 0 {
			return declined
		}
		return nil
	}
	if _, err := OSUpgrade(context.Background(), cfg); !errors.Is(err, declined) {
		t.Fatalf("%v, asked %+v", err, asked)
	}
	if len(asked) != 2 || len(asked[1].Docker) != 1 || len(o.run.scripts) != 0 {
		t.Errorf("asked %+v, scripts %v", asked, o.run.scripts)
	}
}

func TestOSUpgradeQuotesTheFileInItsCommand(t *testing.T) {
	for in, want := range map[string]string{
		"/root/os-1.ctrlz": "/root/os-1.ctrlz",
		"my set.ctrlz":     "'my set.ctrlz'",
		"a'b":              `'a'\''b'`,
		"$(x)":             "'$(x)'",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("shellWord(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOSStageNameAcceptsOnlyTheSetsFiles(t *testing.T) {
	for name, want := range map[string]bool{
		"apply-debs.sh": true, "packages.txt": true, "debs/a_1.deb": true,
		"debs/.deb": false, "debs/x/a.deb": false, "evil.sh": false, "debs/a.sh": false, "a/apply-debs.sh": false, "debs": false,
	} {
		if got := osStageName(name); got != want {
			t.Errorf("osStageName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A good run writes one upgrade run of class os and the note os.upgraded with the reboot flag; a failed script writes a failed run and no
// note; a note that cannot be written leaves the install done and says so. Mutation: dropping the record or the note, or writing the note
// for a failed run, fails one line.
func TestOSUpgradeRecordsItsRunAndNote(t *testing.T) {
	ctx := context.Background()
	o := newOSKit(t, 0)
	arch, ver := o.archive(t, osSet(t), 2*time.Hour)
	o.run.out = "ctrlz-install: reboot_required\n"
	rec := &fakeRec{}
	cfg := o.cfg(arch)
	cfg.Rec = rec
	if res, err := OSUpgrade(ctx, cfg); err != nil || res.NotePending {
		t.Fatalf("%+v %v", res, err)
	}
	// The row is written at the start and again at the end under one id (10.9 item 7), so a run that dies inside apt is on the page.
	// Mutation: recording only after the script leaves no running row.
	if len(rec.runs) != 2 || rec.runs[0].State != opsrec.StateRunning || rec.runs[0].ID != rec.runs[1].ID || rec.runs[0].FinishedAt != "" {
		t.Fatalf("runs %+v", rec.runs)
	}
	if rec.runs[1].Kind != opsrec.KindUpgrade || rec.runs[1].State != opsrec.StateOK || rec.runs[1].Detail["class"] != "os" || rec.runs[1].Detail["reboot_required"] != true || fmt.Sprint(rec.runs[1].Detail["manifest_version"]) != fmt.Sprint(ver) {
		t.Fatalf("runs %+v", rec.runs)
	}
	if len(rec.notes) != 1 || rec.notes[0] != "os.upgraded" || rec.fields["os.upgraded"]["reboot_required"] != "true" {
		t.Errorf("notes %v %v", rec.notes, rec.fields)
	}

	o = newOSKit(t, 5)
	arch, _ = o.archive(t, osSet(t), 2*time.Hour)
	o.run.err = &ExitError{Name: "sh", Code: 1}
	rec = &fakeRec{}
	cfg = o.cfg(arch)
	cfg.Rec = rec
	if _, err := OSUpgrade(ctx, cfg); err == nil {
		t.Fatal("a failing script was a success")
	}
	if len(rec.runs) != 2 || rec.runs[0].State != opsrec.StateRunning || rec.runs[1].State != opsrec.StateFailed || rec.runs[1].Detail["error"] != "failed" || len(rec.notes) != 0 {
		t.Errorf("runs %+v notes %v", rec.runs, rec.notes)
	}

	o = newOSKit(t, 0)
	arch, _ = o.archive(t, osSet(t), 2*time.Hour)
	rec = &fakeRec{failNote: map[string]bool{"os.upgraded": true}}
	cfg = o.cfg(arch)
	cfg.Rec = rec
	if res, err := OSUpgrade(ctx, cfg); err != nil || !res.Done || !res.NotePending {
		t.Fatalf("a refused note: %+v %v", res, err)
	}
}

// ctxRec is a recorder that refuses what it is asked on a cancelled context, as the real one does (it runs a program under ctx).
type ctxRec struct{ fakeRec }

func (c *ctxRec) Record(ctx context.Context, rec opsrec.Record) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.fakeRec.Record(ctx, rec)
}

// A Ctrl-C or a dropped session while apt works does not end the script: it runs on a context the command's end does not cancel, and
// the run ends with its row and its number as ever. Mutation: passing the command's context to the script, whose `sh` hostexec would
// kill.
func TestOSUpgradeScriptOutlivesTheCommandsCancel(t *testing.T) {
	o := newOSKit(t, 5)
	arch, ver := o.archive(t, osSet(t), 2*time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	o.run.during = cancel
	rec := &ctxRec{}
	cfg := o.cfg(arch)
	cfg.Rec = rec
	if _, err := OSUpgrade(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if len(o.run.ctxErr) != 1 || o.run.ctxErr[0] != nil {
		t.Errorf("the script's context: %v", o.run.ctxErr)
	}
	if len(rec.runs) != 2 || rec.runs[1].State != opsrec.StateOK || o.versions(t).OSDebs != ver {
		t.Errorf("runs %+v, versions %+v", rec.runs, o.versions(t))
	}
}

// A cancel before the script starts ends the run with nothing installed, and its row is written although the context is cancelled, so the
// upgrade_failed watch has something to judge (10.9 item 7). Only a note this run made goes with it: it would start a panel that the
// operator stops later, while an earlier run's still asks for its start. Mutations: ending the run with the cancelled context leaves the
// row running; keeping this run's note, or dropping an earlier one that is owed, waits for an open upgrade or cannot be judged.
func TestOSUpgradeCancelBeforeTheScriptEndsTheRow(t *testing.T) {
	for _, c := range []struct {
		name    string
		earlier bool
		change  func(o *osKit, cfg *OSUpgradeConfig)
		kept    bool
	}{
		{"this run's note", false, func(o *osKit, _ *OSUpgradeConfig) { o.run.panel = "active" }, false},
		{"an earlier run's, owed", true, func(*osKit, *OSUpgradeConfig) {}, true},
		{"an earlier run's, under an open upgrade", true, func(_ *osKit, cfg *OSUpgradeConfig) { cfg.UpgradeOpen = func() error { return errors.New("open") } }, true},
		{"an earlier run's, systemd not saying", true, func(o *osKit, _ *OSUpgradeConfig) { o.run.showErr = &ExitError{Name: "systemctl", Code: 1} }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := newOSKit(t, 5)
			arch, _ := o.archive(t, osSet(t), 2*time.Hour)
			note := filepath.Join(o.state, osStackNote)
			o.run.since = "100"
			if c.earlier {
				if err := os.MkdirAll(o.state, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(note, []byte("b1\n100\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			rec := &ctxRec{}
			cfg := o.cfg(arch)
			cfg.BootID = func() string { return "b1" }
			// The running row is the last step before the script.
			cfg.Rec = &cancellingRec{ctxRec: rec, cancel: cancel}
			c.change(o, &cfg)
			if _, err := OSUpgrade(ctx, cfg); err == nil {
				t.Fatal("an interrupted run was a success")
			}
			if len(o.run.scripts) != 0 {
				t.Errorf("the script ran: %v", o.run.scripts)
			}
			if len(rec.runs) != 2 || rec.runs[1].State != opsrec.StateFailed || rec.runs[1].Detail["error"] != "interrupted" || rec.runs[0].ID != rec.runs[1].ID {
				t.Fatalf("runs %+v", rec.runs)
			}
			if v := o.versions(t); v.OSDebs != 5 || len(rec.notes) != 0 {
				t.Errorf("versions %+v notes %v after an interrupted run", v, rec.notes)
			}
			if _, err := os.Lstat(note); (err == nil) != c.kept {
				t.Errorf("the note is kept %v, want %v", err == nil, c.kept)
			}
		})
	}
}

type cancellingRec struct {
	*ctxRec
	cancel context.CancelFunc
}

func (c *cancellingRec) Record(ctx context.Context, rec opsrec.Record) error {
	err := c.ctxRec.Record(ctx, rec)
	c.cancel()
	return err
}
