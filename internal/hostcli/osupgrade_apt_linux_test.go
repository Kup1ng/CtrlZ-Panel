//go:build linux

package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// osAptEnv marks the run of this test binary inside the container.
const osAptEnv = "CTRLZ_OSAPT"

// TestOSUpgradeOnARealApt runs `os upgrade` with nothing standing in for apt, dpkg or the script (p6-ops 7.3 items 1 to 6): the test
// binary runs again as root in a clean Ubuntu 24.04 with no network, builds stand-in packages, signs sets of them with the test's keys
// and installs them through the command with the real runner. What the script itself does with each kind of host is proved by the
// Node's install job, which runs the same file; here is what the command adds around it. The container has no systemd: a stand-in
// systemctl shows only that the command starts a unit that went down, and what systemd does when Docker restarts is for the VM lab.
//
// Mutations it catches: a flag or an argument of the script that the real one refuses; a code of the script lost on the way; a line of
// the script that does not reach the operator; a set that would remove a package recorded as installed; a kept copy that the next run
// cannot use, or one the run removes although it failed; a --repair that does not reach dpkg; a package lock taken with another call
// than apt's; a dpkg-query format or a version comparison that real dpkg answers otherwise; a panel that stays down after a Docker
// update; a full disk that leaves a half copy.
func TestOSUpgradeOnARealApt(t *testing.T) {
	if os.Getenv(osAptEnv) == "1" {
		osAptInContainer(t)
		return
	}
	if testing.Short() {
		t.Skip("-short: container tests skipped")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for this test (use -short to skip)")
	}
	lab, err := os.ReadFile(filepath.Join("..", "..", "scripts", "vmlab", "lab-inputs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// The image by the digest the CI pins, written there and not copied here.
	m := regexp.MustCompile(`RELEASE_APT_IMAGE:-(ubuntu:24\.04@sha256:[0-9a-f]{64})\}`).FindSubmatch(lab)
	if m == nil {
		t.Fatal("lab-inputs.sh names no pinned RELEASE_APT_IMAGE")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, from := range map[string]string{"hostcli.test": self, "apply-debs.sh": filepath.Join("testdata", "apply-debs.sh")} {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	// /small is a disk too full for any set.
	flags := []string{"--rm", "--network", "none", "--tmpfs", "/small:size=16k", "-v", dir + ":/t:ro", "-e", osAptEnv + "=1", "--entrypoint", "/t/hostcli.test"}
	out, err := deploy.DockerRun(ctx, string(m[1]), flags, "-test.run=^TestOSUpgradeOnARealApt$", "-test.v", "-test.count=1", "-test.timeout=8m").CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestOSUpgradeOnARealApt")) {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
}

// sh runs a shell line in the container through the runner of the host tool, with args as $1 and up, and returns what it printed.
func (a *aptHost) sh(ctx context.Context, line string, args ...string) (string, error) {
	out, err := hostexec.Runner{}.Run(ctx, "sh", append([]string{"-c", line, "sh"}, args...)...)
	return string(out), err
}

// must is sh for a step of the test that has to work.
func (a *aptHost) must(line string, args ...string) {
	a.t.Helper()
	if out, err := a.sh(context.Background(), line, args...); err != nil {
		a.t.Fatalf("%s %v: %v\n%s", line, args, err, out)
	}
}

type aptHost struct {
	t *testing.T
	h *bundleImpHost
	// state is the StateDir of the runs, work holds the packages and sets.
	state, work string
	sets        int
}

// deb builds a stand-in package with dpkg-deb and returns its bytes. postinst, when not empty, is the body of its postinst; each of
// fields is one more line of its control file.
func (a *aptHost) deb(pkg, version, postinst string, fields ...string) string {
	a.t.Helper()
	dir, err := os.MkdirTemp(a.work, "deb-*")
	if err != nil {
		a.t.Fatal(err)
	}
	ctl := filepath.Join(dir, "DEBIAN")
	if err := os.MkdirAll(ctl, 0o755); err != nil {
		a.t.Fatal(err)
	}
	control := "Package: " + pkg + "\nVersion: " + version + "\nArchitecture: all\nMaintainer: t <t@invalid>\nDescription: stand-in\n"
	for _, f := range fields {
		control += f + "\n"
	}
	if err := os.WriteFile(filepath.Join(ctl, "control"), []byte(control), 0o644); err != nil {
		a.t.Fatal(err)
	}
	if postinst != "" {
		if err := os.WriteFile(filepath.Join(ctl, "postinst"), []byte("#!/bin/sh\nset -e\n"+postinst+"\n"), 0o755); err != nil {
			a.t.Fatal(err)
		}
	}
	out := dir + ".deb"
	a.must(`exec dpkg-deb --root-owner-group --build "$1" "$2"`, dir, out)
	b, err := os.ReadFile(out)
	if err != nil {
		a.t.Fatal(err)
	}
	return string(b)
}

func (a *aptHost) preinstall(pkg, version string) {
	a.t.Helper()
	p := filepath.Join(a.work, pkg+"-pre.deb")
	if err := os.WriteFile(p, []byte(a.deb(pkg, version, "")), 0o644); err != nil {
		a.t.Fatal(err)
	}
	a.must(`exec dpkg -i "$1"`, p)
}

// set signs a set of the real script and these packages ("name_version" to bytes), newer than every set before it, and returns its
// file and number.
func (a *aptHost) set(debs map[string]string) (string, uint64) {
	a.t.Helper()
	script, err := os.ReadFile("/t/apply-debs.sh")
	if err != nil {
		a.t.Fatal(err)
	}
	files := map[string]string{"apply-debs.sh": string(script), "packages.txt": "stand-ins\n"}
	for n, b := range debs {
		files["debs/"+n+"_all.deb"] = b
	}
	a.sets++
	created := bundleImpNow.Add(time.Duration(a.sets-100) * time.Hour)
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_OS_DEBS, Version: manifest.VersionNumber(created.Unix()), MinVersion: 1,
		CreatedAt: created.Unix(), ExpiresAt: bundleImpNow.Unix() + 86400, Tag: "os"}
	var names []string
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		sum := sha256.Sum256([]byte(files[n]))
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: sum[:], Size: uint64(len(files[n]))})
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		a.t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(m.Kind), Payload: payload}
	for _, k := range a.h.keys {
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(k.Public().(ed25519.PublicKey)), Sig: ed25519.Sign(k, manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, env, m, func(p string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(files[p])), nil }); err != nil {
		a.t.Fatal(err)
	}
	p := filepath.Join(a.work, "set-"+hex.EncodeToString([]byte{byte(a.sets)})+".ctrlz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		a.t.Fatal(err)
	}
	return p, m.Version
}

// run is `os upgrade` with the real runner, apt and package lock; the input is what the operator types.
func (a *aptHost) run(stateDir, input string, wait time.Duration, args ...string) int {
	a.t.Helper()
	e := a.h.env()
	e.Stdin = strings.NewReader(input)
	e.Ops.Rec = osCLIRec{}
	e.Ops.Paths.HostTool.StateDir = stateDir
	e.Backup.Paths.Ops = a.work
	if wait != 0 {
		e.OSUpgrade = func(c *hostops.OSUpgradeConfig) { c.DpkgWait = wait }
	}
	code := runOS(context.Background(), e, append([]string{"upgrade"}, args...))
	a.t.Logf("os upgrade %v: exit %d\n%s%s", args, code, a.h.stdout.String(), a.h.stderr.String())
	return code
}

// terminal runs f with the process's standard error in a file and returns what arrived there: the runner gives the script's standard
// error to the operator's terminal as it is, so the command's own writers never see it.
func (a *aptHost) terminal(f func()) string {
	a.t.Helper()
	file, err := os.CreateTemp(a.work, "stderr-*")
	if err != nil {
		a.t.Fatal(err)
	}
	defer file.Close()
	old := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = old }()
	f()
	b, err := os.ReadFile(file.Name())
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Logf("on the terminal:\n%s", b)
	return string(b)
}

// dpkg is dpkg's word and version of pkg.
func (a *aptHost) dpkg(pkg string) string {
	a.t.Helper()
	out, err := a.sh(context.Background(), `exec dpkg-query -W -f '${db:Status-Status} ${Version}' "$1"`, pkg)
	if err != nil {
		a.t.Fatalf("dpkg-query %s: %v", pkg, err)
	}
	return out
}

// is fails unless dpkg holds pkg in this state at this version.
func (a *aptHost) is(pkg, state, version string) {
	a.t.Helper()
	if got := a.dpkg(pkg); got != state+" "+version {
		a.t.Fatalf("%s is %q, want %s %s", pkg, got, state, version)
	}
}

// holds fails unless the recorded os_debs number is ver and the copies kept are those of the numbers given.
func (a *aptHost) holds(ver uint64, kept ...uint64) {
	a.t.Helper()
	v, err := trust.ReadVersions(a.h.trustDir)
	if err != nil {
		a.t.Fatal(err)
	}
	if v.OSDebs != ver {
		a.t.Fatalf("os_debs is %d, want %d", v.OSDebs, ver)
	}
	ents, _ := os.ReadDir(filepath.Join(a.state, "os"))
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	var want []string
	for _, k := range kept {
		want = append(want, strconv.FormatUint(k, 10))
	}
	if !slices.Equal(got, want) {
		a.t.Fatalf("the copies are %v, want %v", got, want)
	}
}

// osStandInSystemctl keeps the state of one unit in /tmp/unit and notes every call. `is-active` answers as systemd does, with the word
// and a status that is 0 only for a unit that runs.
const osStandInSystemctl = `#!/bin/sh
echo "$*" >>/tmp/systemctl.log
state=$(cat /tmp/unit 2>/dev/null || echo inactive)
case $1 in
is-active)
	echo "$state"
	[ "$state" = active ]
	;;
start) echo active >/tmp/unit ;;
esac
`

func osAptInContainer(t *testing.T) {
	a := &aptHost{t: t, h: newBundleImpHost(t), state: t.TempDir(), work: t.TempDir()}
	const script = `[ -e /tmp/allow ] || { echo "stand-in postinst says no" >&2; exit 1; }`
	a.preinstall("ctrlz-a", "1.0")
	a.preinstall("ctrlz-ahead", "3.0")
	a.preinstall("ctrlz-r", "1.0")

	// A full disk at the unpacking: nothing of a copy is left and nothing changed.
	good, v1 := a.set(map[string]string{"ctrlz-a_2.0": a.deb("ctrlz-a", "2.0", ": >/var/run/reboot-required"), "ctrlz-ahead_2.0": a.deb("ctrlz-ahead", "2.0", "")})
	if code := a.run("/small", "", 0, good); code != ExitFailed || !strings.Contains(a.h.stderr.String(), "no space left") {
		t.Fatalf("a full disk: exit %d, %q", code, a.h.stderr.String())
	}
	if ents, _ := os.ReadDir("/small/os"); len(ents) != 0 {
		t.Fatalf("a full disk left %v", ents)
	}
	a.is("ctrlz-a", "installed", "1.0")

	// A good set with a package the host has newer: that one stays and is named, which is no failure, and the script's reboot line
	// reaches the trust directory.
	if code := a.run(a.state, "", 0, good); code != ExitOK {
		t.Fatalf("a good set: exit %d", code)
	}
	a.is("ctrlz-a", "installed", "2.0")
	a.is("ctrlz-ahead", "installed", "3.0")
	if out := a.h.stdout.String(); !strings.Contains(out, "they stay as they are: ctrlz-ahead") || !strings.Contains(out, "a reboot is needed") {
		t.Fatalf("the operator is not told of the newer package or the reboot: %q", out)
	}
	if v, err := trust.ReadVersions(a.h.trustDir); err != nil || !v.RebootRequired {
		t.Fatalf("reboot_required is not recorded: %+v %v", v, err)
	}
	a.holds(v1)
	a.must("exec rm -f /var/run/reboot-required")

	// A set that would remove a package of the host is refused at apt's dry run: nothing moves, no number is recorded, and the copy
	// stays.
	removing, v2 := a.set(map[string]string{"ctrlz-a_2.5": a.deb("ctrlz-a", "2.5", "", "Conflicts: ctrlz-r")})
	var code int
	said := a.terminal(func() { code = a.run(a.state, "", 0, removing) })
	if code != ExitFailed || !strings.Contains(said, "apt would remove: ctrlz-r") || !strings.Contains(a.h.stderr.String(), "the install of the packages failed") {
		t.Fatalf("a set that removes a package: exit %d, terminal %q, command %q", code, said, a.h.stderr.String())
	}
	a.is("ctrlz-a", "installed", "2.0")
	a.is("ctrlz-r", "installed", "1.0")
	a.holds(v1, v2)

	// A held package is exit 11 and no package moves.
	a.must("exec apt-mark hold ctrlz-a")
	bad, v3 := a.set(map[string]string{"ctrlz-a_3.0": a.deb("ctrlz-a", "3.0", script)})
	if code := a.run(a.state, "", 0, bad); code != hostops.ExitOSHeld {
		t.Fatalf("held: exit %d", code)
	}
	a.is("ctrlz-a", "installed", "2.0")
	a.holds(v1, v3)
	a.must("exec apt-mark unhold ctrlz-a")

	// A maintainer script that fails is 14; the host is then unfinished, and a plain run says 10 and changes nothing.
	if code := a.run(a.state, "", 0, bad); code != hostops.ExitOSScript {
		t.Fatalf("a failing postinst: exit %d", code)
	}
	a.is("ctrlz-a", "half-configured", "3.0")
	a.holds(v1, v3)
	if code := a.run(a.state, "", 0, bad); code != hostops.ExitOSInterrupted || !strings.Contains(a.h.stderr.String(), "sudo ctrlz os upgrade "+bad+" --repair") {
		t.Fatalf("a plain run over an unfinished host: exit %d, %q", code, a.h.stderr.String())
	}
	if err := os.WriteFile("/tmp/allow", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := a.run(a.state, "", 0, bad, "--repair"); code != ExitOK {
		t.Fatalf("the repair: exit %d", code)
	}
	a.is("ctrlz-a", "installed", "3.0")
	a.holds(v3)

	// A cut between unpack and configure, as at a power cut: dpkg is killed while it configures the one package, and the one that
	// needs it is unpacked and waits. The run does not finish, a plain run refuses, --repair mends both, with no network.
	a.preinstall("ctrlz-b", "1.0")
	cut, v4 := a.set(map[string]string{
		"ctrlz-a_4.0": a.deb("ctrlz-a", "4.0", `[ -e /tmp/cut ] || { : >/tmp/cut; kill -9 "$PPID"; }`),
		"ctrlz-b_2.0": a.deb("ctrlz-b", "2.0", "", "Depends: ctrlz-a (= 4.0)"),
	})
	if code := a.run(a.state, "", 0, cut); code != hostops.ExitOSInstall && code != hostops.ExitOSScript {
		t.Fatalf("a killed dpkg: exit %d", code)
	}
	a.holds(v3, v4)
	// Whether apt had unpacked the second one by then is its own choice of order, so it is made sure of.
	if a.dpkg("ctrlz-b") != "unpacked 2.0" {
		a.must(`exec dpkg --unpack "$1"`, filepath.Join(a.state, "os", strconv.FormatUint(v4, 10), "debs", "ctrlz-b_2.0_all.deb"))
	}
	a.is("ctrlz-a", "half-configured", "4.0")
	a.is("ctrlz-b", "unpacked", "2.0")
	if code := a.run(a.state, "", 0, cut); code != hostops.ExitOSInterrupted {
		t.Fatalf("a plain run after the cut: exit %d", code)
	}
	a.is("ctrlz-b", "unpacked", "2.0")
	if code := a.run(a.state, "", 0, cut, "--repair"); code != ExitOK {
		t.Fatalf("the repair after the cut: exit %d", code)
	}
	a.is("ctrlz-a", "installed", "4.0")
	a.is("ctrlz-b", "installed", "2.0")
	a.holds(v4)
	// The next sets move ctrlz-a alone.
	a.must("exec dpkg -r ctrlz-b")

	// The host has a Docker before the lock is taken: dpkg -i needs the same lock.
	a.preinstall("docker-ce", "1.0")
	// Its postinst takes the panel's unit down, as the restart of the daemon does.
	docker, v5 := a.set(map[string]string{"ctrlz-a_5.0": a.deb("ctrlz-a", "5.0", ""), "docker-ce_2.0": a.deb("docker-ce", "2.0", "echo inactive >/tmp/unit")})

	// Another apt or dpkg that holds the package lock: the run waits, then changes nothing. The lock is taken as apt takes it.
	// perl takes the place of the shell, so that the cancel below ends the holder itself.
	const hold = `exec perl -e 'use Fcntl; open(F, ">>", "/var/lib/dpkg/lock-frontend") or die; my $l = pack("ssx4qqix4", F_WRLCK, 0, 0, 0, 0); fcntl(F, F_SETLK, $l) or die; open(M, ">", $ARGV[0]) or die; close(M); sleep 60' "$1"`
	holding, release := context.WithCancel(context.Background())
	defer release()
	mark, ended := filepath.Join(a.work, "locked"), make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = a.sh(holding, hold, mark)
	}()
	for i := 0; ; i++ {
		if _, err := os.Stat(mark); err == nil {
			break
		}
		if i == 200 {
			t.Fatal("the lock holder did not take the lock")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if code := a.run(a.state, "", 2*time.Second, "--yes", docker); code != ExitFailed || !strings.Contains(a.h.stderr.String(), "holds the package lock") {
		t.Fatalf("a held lock: exit %d, %q", code, a.h.stderr.String())
	}
	a.is("ctrlz-a", "installed", "4.0")
	a.holds(v4)
	release()
	<-ended

	// A Docker update: no answer is no, and the real dpkg-query and version order say which package moves. A confirmed one starts
	// the panel again after the script.
	if err := os.WriteFile("/usr/local/bin/systemctl", []byte(osStandInSystemctl), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/tmp/unit", []byte("active\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := a.run(a.state, "", 0, docker); code != ExitNoConfirm || !strings.Contains(a.h.stdout.String(), "docker-ce 1.0 -> 2.0") {
		t.Fatalf("an unanswered Docker update: exit %d, %q", code, a.h.stdout.String())
	}
	a.is("docker-ce", "installed", "1.0")
	a.holds(v4)
	if code := a.run(a.state, "y\n", 0, docker); code != ExitOK {
		t.Fatalf("a confirmed Docker update: exit %d", code)
	}
	a.is("docker-ce", "installed", "2.0")
	a.is("ctrlz-a", "installed", "5.0")
	a.holds(v5)
	calls, err := os.ReadFile("/tmp/systemctl.log")
	if err != nil {
		t.Fatal(err)
	}
	unit, err := os.ReadFile("/tmp/unit")
	if err != nil {
		t.Fatal(err)
	}
	// One start: the declined run changed nothing, so it had nothing to start.
	if strings.Count(string(calls), "start ctrlz-panel.service\n") != 1 || strings.TrimSpace(string(unit)) != "active" {
		t.Fatalf("the panel after the Docker update is %q, calls:\n%s", unit, calls)
	}
	if _, err := os.Lstat(filepath.Join(a.state, "os-stack-was-up")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the note that the panel was up stays: %v", err)
	}
}
