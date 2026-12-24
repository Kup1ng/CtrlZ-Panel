package hostexec

// The gate and the units of `ctrlz adopt` against the programs that decide about them. internal/hostops tests their order with a model of
// systemd and nft; what a model can not say is what nft makes of the text, what the rules do to a packet, how nft prints a chain back and
// whether systemd knows the keys. These tests live here because only this package may start a program.

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// onARealHost runs a script of testdata and returns what it printed. Exit code 77 says this machine has not got what the script needs: a
// skip on a developer's machine, and a failure on GitHub, where CTRLZ_CI is set and root is to be had by sudo.
func onARealHost(t *testing.T, script string, args ...string) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the script needs Linux")
	}
	ci := os.Getenv("CTRLZ_CI") != ""
	how := ""
	if ci {
		how = "sudo"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := Runner{}.Run(ctx, "sh", append([]string{filepath.Join("testdata", script), how}, args...)...)
	var ee *hostops.ExitError
	if errors.As(err, &ee) && ee.Code == 77 && !ci {
		t.Skip("this machine can not run " + script)
	}
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return string(out)
}

func writeFile(t *testing.T, file, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

// listed answers `nft list chain` with what the real nft printed for it.
type listed map[string]string

func (l listed) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	return []byte(l[args[len(args)-1]]), nil
}

func (l listed) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return l.Run(ctx, name, args...)
}

// The gate of 6.2 over packets: what is closed to a computer outside and to a container, what stays open, that open connections to 80, 443
// and 9443 carry no further byte, that a dial to 9443 is recorded, that the boot rule's two commands load it and see it, and that its
// removal leaves every door as it was. Mutations: any rule of RenderAdoptGate removed or widened, a check of the boot rule that passes with no
// gate, and a read back that does not understand nft's own words.
func TestAdoptGateAgainstNftAndPackets(t *testing.T) {
	dir := t.TempDir()
	addr := netip.MustParseAddr
	gate := writeFile(t, filepath.Join(dir, "gate.nft"), hostops.RenderAdoptGate(hostops.GateInput{
		Probes:     []netip.Addr{addr("192.0.2.2"), addr("fd00:1::2")},
		RoleProbes: []netip.Addr{addr("192.0.2.5")},
	}))
	removal := writeFile(t, filepath.Join(dir, "remove.nft"), hostops.AdoptGateDelete())
	// The commands as systemd would hand them to the shell; the rule writes nothing systemd would expand.
	var cmds []string
	for _, l := range strings.Split(hostops.RenderAdoptBootRule(gate), "\n") {
		if c, ok := strings.CutPrefix(l, "ExecStartPre="); ok {
			cmds = append(cmds, c)
		}
	}
	boot := writeFile(t, filepath.Join(dir, "boot"), strings.Join(cmds, "\n")+"\n")

	out := onARealHost(t, "adopt-gate-netns.sh", gate, removal, boot)
	chains := listed{}
	for _, part := range strings.Split(out, "== chain ")[1:] {
		name, listing, ok := strings.Cut(part, "\n")
		if !ok {
			t.Fatalf("no listing of %q", name)
		}
		listing, _, _ = strings.Cut(listing, "== end")
		chains[name] = listing
	}
	if len(chains) != 3 {
		t.Fatalf("listings of %d chains:\n%s", len(chains), out)
	}
	if err := (hostops.AdoptGuard{Run: chains}).GateLoaded(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// systemd takes the job, the way back, the deadline and Docker's drop-in without a word about them: an unknown key, such as the two of the
// growing restart delay on an older systemd, is only a warning at run time. Mutations: a misspelled or misplaced directive in any of the four.
func TestAdoptUnitsAsSystemdReadsThem(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) { writeFile(t, filepath.Join(dir, name), text) }
	write(hostops.AdoptJobUnit, hostops.RenderAdoptJob("/bin/true"))
	write(hostops.AdoptBackUnit, hostops.RenderAdoptBack("/bin/true"))
	write(hostops.AdoptDeadlineUnit, hostops.RenderAdoptDeadline("verify", time.Hour))
	write(hostops.AdoptCleanupUnit, hostops.RenderAdoptCleanup("/bin/true"))
	write(hostops.AdoptCleanupTimer, hostops.RenderAdoptCleanupTimer())
	// A stand-in for Docker's unit, so that the drop-in is read whether or not this machine has Docker.
	write("docker.service", "[Unit]\nDescription=stand-in\n\n[Service]\nExecStart=/bin/true\n")
	write(hostops.AdoptBootRuleName, hostops.RenderAdoptBootRule(filepath.Join(dir, "gate.nft")))
	onARealHost(t, "adopt-units-verify.sh", dir)
}

// answered answers the guard with what the systemd of this machine said, by the words of the call.
type answered struct {
	said  map[string]string
	calls []string
}

func (a *answered) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	a.calls = append(a.calls, call)
	for prefix, part := range map[string]string{
		"systemctl is-enabled ":                             "is-enabled",
		"systemctl show docker.service ":                    "drop-ins",
		"systemctl show " + hostops.AdoptDeadlineUnit + " ": "deadline",
		"systemctl show " + hostops.AdoptBackUnit + " ":     "waiting",
	} {
		if strings.HasPrefix(call, prefix) {
			return []byte(a.said[part]), nil
		}
	}
	return nil, nil
}

func (a *answered) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return a.Run(ctx, name, args...)
}

// The guard reads the answers of a real systemd: Armed accepts what it prints for an enabled way back, a drop-in of Docker and a deadline
// that waits for the point its file names, and StartBack restarts a unit that waits for its next try. The script also shows the two reasons:
// a plain start of such a unit runs nothing until the wait is over, and the deadline stays where it is over a daemon-reload. Mutations: a
// property or a word the guard looks for that systemd does not print; a span of systemd's that the guard reads wrongly; OnActiveSec in the
// timer, which the reload moves; StartBack with a plain start in every state.
func TestAdoptUnitsUnderRealSystemd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the script needs Linux")
	}
	at, err := hostops.AdoptDeadlinePoint()
	if err != nil {
		t.Fatal(err)
	}
	deadline := hostops.RenderAdoptDeadline("live", at)
	dir := t.TempDir()
	probe := writeFile(t, filepath.Join(dir, "probe"), "#!/bin/sh\necho run >>\"$(dirname \"$0\")/tries\"\nexit 1\n")
	if err := os.Chmod(probe, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, hostops.AdoptBackUnit), hostops.RenderAdoptBack(probe))
	writeFile(t, filepath.Join(dir, hostops.AdoptDeadlineUnit), deadline)
	// Only the drop-in's name is asked for; the real boot rule would load a gate if Docker were restarted meanwhile.
	writeFile(t, filepath.Join(dir, "dropin.conf"), "# A stand-in of the boot rule.\n[Service]\n")
	out := onARealHost(t, "adopt-units-live.sh", dir)

	a := &answered{said: map[string]string{}}
	for _, part := range strings.Split(out, "== ")[1:] {
		name, text, _ := strings.Cut(part, "\n")
		a.said[name] = text
	}
	host := t.TempDir()
	paths := hostops.AdoptPaths{Work: filepath.Join(host, "adopt"), SystemdDir: filepath.Join(host, "systemd")}
	// The units lay in the machine's own directory; the guard under test has its directory here.
	a.said["drop-ins"] = strings.ReplaceAll(a.said["drop-ins"], "/etc/systemd/system", paths.SystemdDir)
	if err := os.Chmod(writeFile(t, paths.Tool(), "tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	gate := writeFile(t, filepath.Join(paths.Work, "gate.nft"), hostops.RenderAdoptGate(hostops.GateInput{}))
	writeFile(t, filepath.Join(paths.SystemdDir, filepath.FromSlash(hostops.AdoptBootRuleName)), hostops.RenderAdoptBootRule(gate))
	writeFile(t, filepath.Join(paths.SystemdDir, hostops.AdoptDeadlineUnit), deadline)
	// No adopt.json and the boot rule: the table says to go back.
	guard := hostops.AdoptGuard{Paths: paths, Run: a, State: hostops.AdoptStore{Dir: host}}
	if err := guard.Armed(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := guard.StartBack(context.Background()); err != nil {
		t.Fatal(err)
	}
	if last := a.calls[len(a.calls)-1]; last != "systemctl restart --no-block "+hostops.AdoptBackUnit {
		t.Fatalf("a waiting unit: %q\n%s", last, out)
	}
}
