package hostops

// adoptHost is a model of the parts of systemd and nft that AdoptGuard uses. It answers from the unit files that were on the disk at the last
// daemon-reload, as systemd does, so a step that forgets to reload is seen. What real systemd and nft make of the units and the gate is tested
// on them (internal/hostexec, adopt_real_test.go); this model is for the order of the steps and for a kill between any two.
//
// Two habits of systemd are part of it because the guard has to live with them: a daemon-reload counts the span of a waiting OnActiveSec
// timer from the reload again (systemd 255), and a stop leaves a failed unit failed.

import (
	"context"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type adoptHost struct {
	t    *testing.T
	g    AdoptGuard
	gate GateInput

	// loaded are the unit files systemd has read, by their path below the unit directory.
	loaded  map[string]bool
	enabled map[string]bool
	// timer is the deadline timer's sub state, "" while it is inactive; job is the run unit's active state.
	timer, job string
	// now is the time since boot, which the guard reads, and next the time a waiting timer elapses at. timerFile is the text of the
	// deadline timer that systemd read last.
	now, next time.Duration
	timerFile string
	// back is the way back's sub state, "" while it is dead, and tries the number of times its command was started.
	back  string
	tries int
	// table is the text of the gate that is in the kernel, "" for none.
	table string
	// dockerUp is what the last reboot left of Docker.
	dockerUp bool
	calls    []string
	// refuse makes every call that starts with it end with code 1.
	refuse string
	// immortal is a run unit that a stop does not end.
	immortal bool
}

func newAdoptHost(t *testing.T) *adoptHost {
	t.Helper()
	d := t.TempDir()
	paths := AdoptPaths{Work: filepath.Join(d, "adopt"), SystemdDir: filepath.Join(d, "systemd")}
	for _, dir := range []string{paths.Work, paths.SystemdDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(paths.Tool(), []byte("tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &adoptHost{t: t, loaded: map[string]bool{}, enabled: map[string]bool{}, dockerUp: true,
		now:  26*time.Hour + 3500*time.Millisecond,
		gate: GateInput{Probes: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, DockerIfs: []string{"docker0"}}}
	h.g = AdoptGuard{Paths: paths, Run: h, State: adoptTestStore(t), uptime: func() (time.Duration, error) { return h.now, nil }}
	return h
}

func (h *adoptHost) begin() {
	h.t.Helper()
	if err := h.g.State.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
		h.t.Fatal(err)
	}
}

// write is a write of adopt.json by the run, which is a step of its own between the guard's.
func (h *adoptHost) write(step string, change func(*AdoptState)) error {
	if err := h.g.at(step); err != nil {
		return err
	}
	return update(h.g.State, change)
}

func (h *adoptHost) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return h.exec(nil, name, args)
}

func (h *adoptHost) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	var b []byte
	if in != nil {
		var err error
		if b, err = io.ReadAll(in); err != nil {
			return nil, err
		}
	}
	return h.exec(b, name, args)
}

func (h *adoptHost) exec(stdin []byte, name string, args []string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	h.calls = append(h.calls, call)
	if h.refuse != "" && strings.HasPrefix(call, h.refuse) {
		return nil, &ExitError{name, 1}
	}
	switch name {
	case "systemctl":
		return h.systemctl(args)
	case "nft":
		return h.nft(stdin, args)
	}
	h.t.Errorf("the guard ran %q", call)
	return nil, &ExitError{name, 127}
}

func (h *adoptHost) systemctl(args []string) ([]byte, error) {
	unit := args[len(args)-1]
	switch args[0] {
	case "daemon-reload":
		h.reload()
	case "enable":
		if !h.there(unit) {
			return nil, &ExitError{"systemctl", 1}
		}
		h.enabled[unit] = true
		h.loaded[unit] = true
	case "disable":
		delete(h.enabled, unit)
	case "is-enabled":
		if h.enabled[unit] {
			return []byte("enabled\n"), nil
		}
		return []byte("disabled\n"), &ExitError{"systemctl", 1}
	case "start", "restart":
		if !h.loaded[unit] {
			return nil, &ExitError{"systemctl", 5}
		}
		switch unit {
		case AdoptBackUnit:
			// systemd 254 and later queue a start of a unit that waits for its next try until the wait is over; a restart does not wait.
			// A start of a try that runs is no new start, and a restart kills it.
			if args[0] == "restart" || h.back == "" {
				h.back = "start"
				h.tries++
			}
		case AdoptDeadlineUnit:
			// A start of a timer that is active is no new start.
			if h.timer == "" {
				h.timer, h.next = "waiting", h.elapse()
			}
		case AdoptJobUnit:
			h.job = "activating"
		}
	case "stop":
		switch unit {
		case AdoptDeadlineUnit:
			h.timer = ""
		case AdoptJobUnit:
			// A stop does not clear a failure.
			if !h.immortal && h.job != "failed" {
				h.job = "inactive"
			}
		}
	case "reset-failed":
		if unit == AdoptJobUnit && h.job == "failed" {
			h.job = ""
		}
	case "kill":
		if unit == AdoptJobUnit && !h.immortal {
			h.job = "failed"
		}
	case "show":
		return []byte(h.show(args[1])), nil
	}
	return nil, nil
}

func (h *adoptHost) show(unit string) string {
	switch unit {
	case AdoptBackUnit:
		switch h.back {
		case "":
			return "ActiveState=inactive\nSubState=dead\n"
		case "auto-restart":
			return "ActiveState=activating\nSubState=auto-restart\n"
		}
		return "ActiveState=activating\nSubState=" + h.back + "\n"
	case "docker.service":
		paths := "/usr/lib/systemd/system/docker.service.d/other.conf"
		if h.loaded[AdoptBootRuleName] {
			paths += " " + h.g.Paths.bootRuleFile()
		}
		return "DropInPaths=" + paths + "\n"
	case AdoptDeadlineUnit:
		switch h.timer {
		case "":
			return "ActiveState=inactive\nSubState=dead\nNextElapseUSecMonotonic=infinity\n"
		case "waiting":
			return "NextElapseUSecMonotonic=" + spanText(h.next) + "\nActiveState=active\nSubState=waiting\n"
		}
		return "ActiveState=active\nSubState=" + h.timer + "\nNextElapseUSecMonotonic=infinity\n"
	case AdoptJobUnit:
		if h.job != "" {
			return "ActiveState=" + h.job + "\n"
		}
	}
	return "ActiveState=inactive\n"
}

func (h *adoptHost) nft(stdin []byte, args []string) ([]byte, error) {
	fail := &ExitError{"nft", 1}
	// The real nft takes a whole ruleset, and also an empty file or one cut after its table and delete lines: those load and close
	// nothing, so the model must not do the Go check's work for it.
	loadable := func(file string) (string, bool) {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", false
		}
		if strings.Contains(string(b), "table inet ctrlz_gate {") {
			return string(b), true
		}
		for _, l := range lines(string(b)) {
			switch l {
			case "table inet ctrlz_gate", "delete table inet ctrlz_gate":
			default:
				return "", false
			}
		}
		return string(b), true
	}
	switch {
	case args[0] == "-c":
		if _, ok := loadable(args[2]); !ok {
			return nil, fail
		}
	case args[0] == "-f" && args[1] == "-":
		if string(stdin) != AdoptGateDelete() {
			return nil, fail
		}
		h.table = ""
	case args[0] == "-f":
		text, ok := loadable(args[1])
		if !ok {
			return nil, fail
		}
		switch {
		case strings.Contains(text, "table inet ctrlz_gate {"):
			h.table = text
		case strings.Contains(text, "delete table inet ctrlz_gate"):
			h.table = ""
		}
	case args[0] == "list" && args[1] == "tables":
		out := "table ip filter\n"
		if h.table != "" {
			out += "table inet ctrlz_gate\n"
		}
		return []byte(out), nil
	case args[0] == "list" && args[1] == "chain":
		_, body, ok := strings.Cut(h.table, "\tchain "+args[4]+" {\n")
		if !ok {
			return nil, fail
		}
		body, _, _ = strings.Cut(body, "\n\t}")
		return []byte("table inet ctrlz_gate {\n\tchain " + args[4] + " {\n" + body + "\n\t}\n}\n"), nil
	}
	return nil, nil
}

func (h *adoptHost) reload() {
	h.loaded = map[string]bool{}
	err := filepath.WalkDir(h.g.Paths.SystemdDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(h.g.Paths.SystemdDir, p)
		if err != nil {
			return err
		}
		h.loaded[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if h.loaded[AdoptDeadlineUnit] {
		h.timerFile = h.read(h.g.Paths.unit(AdoptDeadlineUnit))
		if h.timer == "waiting" {
			h.next = h.elapse()
		}
	}
}

// elapse is the time systemd computes for a timer that starts, or starts to wait again after a reload, from the file it read: a span of
// OnActiveSec counts from now, and OnBootSec from boot.
func (h *adoptHost) elapse() time.Duration {
	h.t.Helper()
	for _, l := range lines(h.timerFile) {
		if v, ok := strings.CutPrefix(l, "OnBootSec="); ok {
			if d, ok := parseSpan(v); ok {
				return d
			}
		}
		if v, ok := strings.CutPrefix(l, "OnActiveSec="); ok {
			if d, ok := parseSpan(v); ok {
				return h.now + d
			}
		}
	}
	h.t.Fatalf("a timer with no time it could elapse at: %q", h.timerFile)
	return 0
}

// spanText writes a span as `systemctl show` does.
func spanText(d time.Duration) string {
	var parts []string
	for _, u := range []struct {
		name string
		size time.Duration
	}{{"w", 7 * 24 * time.Hour}, {"d", 24 * time.Hour}, {"h", time.Hour}, {"min", time.Minute}} {
		if d >= u.size {
			parts = append(parts, strconv.FormatInt(int64(d/u.size), 10)+u.name)
			d %= u.size
		}
	}
	if d > 0 || len(parts) == 0 {
		parts = append(parts, strconv.FormatFloat(d.Seconds(), 'f', -1, 64)+"s")
	}
	return strings.Join(parts, " ")
}

// daemonReload is a reload that somebody else asks for: ApplyHost during the run, a package's upgrade or a person.
func (h *adoptHost) daemonReload() {
	h.t.Helper()
	if _, err := h.Run(context.Background(), "systemctl", "daemon-reload"); err != nil {
		h.t.Fatal(err)
	}
}

// reboot loses what the kernel and the running systemd held, reads the disk again and starts Docker behind whatever the boot rule says.
func (h *adoptHost) reboot() {
	h.table, h.timer, h.job, h.back = "", "", "", ""
	h.now, h.next = 30*time.Second, 0
	h.reload()
	h.dockerUp = true
	if !h.loaded[AdoptBootRuleName] {
		return
	}
	for _, l := range strings.Split(h.read(h.g.Paths.bootRuleFile()), "\n") {
		file, ok := strings.CutPrefix(l, "ExecStartPre=/usr/sbin/nft -f ")
		if !ok {
			continue
		}
		if _, err := h.nft(nil, []string{"-f", file}); err != nil {
			h.dockerUp = false
		}
		// The second command of the rule: a drop in each chain, or Docker does not start.
		if h.g.GateLoaded(context.Background()) != nil {
			h.dockerUp = false
		}
		return
	}
	h.t.Fatal("the boot rule loads no file")
}

func (h *adoptHost) there(unit string) bool {
	ok, err := present(h.g.Paths.unit(unit))
	if err != nil {
		h.t.Fatal(err)
	}
	return ok
}

func (h *adoptHost) bootRule() bool { return h.there(AdoptBootRuleName) }

func (h *adoptHost) read(file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	return string(b)
}

func (h *adoptHost) gateFile() string { return h.read(h.g.Paths.gateFile()) }

// at is the index of the first call that starts with prefix, -1 for none.
func (h *adoptHost) at(prefix string) int {
	for i, c := range h.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func (h *adoptHost) loadCall() string { return "nft -f " + h.g.Paths.gateFile() }
