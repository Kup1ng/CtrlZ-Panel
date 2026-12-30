package hostops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// The directives of 6.1, each on a line of its own. Mutations: any one dropped or changed; an ExecCondition on the way back; an [Install] on
// the timer or the job; an enabled job would start the conversion again at a boot.
func TestAdoptUnitsSayWhat61Says(t *testing.T) {
	const tool = "/var/lib/ctrlz-host/adopt/ctrlz"
	for name, c := range map[string]struct {
		text        string
		want, never []string
	}{
		"job": {RenderAdoptJob(tool), []string{"OnFailure=ctrlz-adopt-back.service", "Type=oneshot", "KillMode=control-group", "TimeoutStartSec=900",
			"ExecStart=" + tool + " adopt job"}, []string{"Restart=", "[Install]", "RemainAfterExit="}},
		"back": {RenderAdoptBack(tool), []string{"After=docker.service", "StartLimitIntervalSec=0", "Type=oneshot", "ExecStart=" + tool + " adopt back --unit",
			"TimeoutStartSec=720", "Restart=on-failure", "RestartSec=30", "RestartSteps=5", "RestartMaxDelaySec=300", "WantedBy=multi-user.target"},
			[]string{"ExecCondition=", "Requires=", "RemainAfterExit="}},
		// A point since boot: a span from the timer's start is counted again at every daemon-reload, and the calendar follows the wall clock.
		"deadline": {RenderAdoptDeadline("r1", 93784*time.Second), []string{"OnBootSec=93784s", "AccuracySec=1s", "Unit=ctrlz-adopt-back.service"},
			[]string{"OnCalendar=", "OnActiveSec=", "Persistent=", "[Install]"}},
		"boot rule": {RenderAdoptBootRule("/var/lib/ctrlz-host/adopt/gate.nft"), []string{"[Service]",
			"ExecStartPre=/usr/sbin/nft -f /var/lib/ctrlz-host/adopt/gate.nft",
			"ExecStartPre=/bin/sh -c '" +
				"/usr/sbin/nft list chain inet ctrlz_gate prerouting | /usr/bin/grep -q -w drop && " +
				"/usr/sbin/nft list chain inet ctrlz_gate forward | /usr/bin/grep -q -w drop && " +
				"/usr/sbin/nft list chain inet ctrlz_gate input | /usr/bin/grep -q -w drop'",
			"TimeoutStartSec=180"}, []string{"ExecStartPre=-", "ExecStartPre=" + tool}},
	} {
		got := map[string]bool{}
		for _, l := range lines(c.text) {
			got[l] = true
			for _, bad := range c.never {
				if strings.HasPrefix(l, bad) {
					t.Errorf("%s holds %q", name, l)
				}
			}
			// systemd expands both, so neither may stand in a command.
			if strings.HasPrefix(l, "Exec") && strings.ContainsAny(l, "$%") {
				t.Errorf("%s: %q holds a character systemd expands", name, l)
			}
		}
		for _, w := range c.want {
			if !got[w] {
				t.Errorf("%s lacks %q", name, w)
			}
		}
	}
}

// The units run the copy of the tool that the messages of an open run name. Mutation: another work directory in DefaultAdoptPaths.
func TestAdoptDefaultPathsNameTheToolOfTheMessages(t *testing.T) {
	p := DefaultAdoptPaths()
	if filepath.ToSlash(p.Tool()) != hostlock.AdoptToolPath {
		t.Errorf("tool %s, want %s", p.Tool(), hostlock.AdoptToolPath)
	}
	if filepath.ToSlash(p.gateFile()) != "/var/lib/ctrlz-host/adopt/gate.nft" {
		t.Errorf("gate %s", p.gateFile())
	}
	if filepath.ToSlash(p.bootRuleFile()) != "/etc/systemd/system/docker.service.d/ctrlz-adopt.conf" {
		t.Errorf("boot rule %s", p.bootRuleFile())
	}
	// None of them is a name ApplyHost would take for a release's unit and remove: they are not listed in a release.
	for _, u := range []string{AdoptJobUnit, AdoptBackUnit, AdoptDeadlineUnit, AdoptBootRuleName} {
		if _, err := os.Stat(filepath.Join(unitsDir, filepath.FromSlash(u))); err == nil {
			t.Errorf("%s is a unit of the release tree too", u)
		}
	}
}

// The way back is armed and seen waiting before the gate closes, and the boot rule is read by systemd by then. Mutations: CloseGate before the
// read back, the timer started before the boot rule, no daemon-reload after the rule, and Arm loading the gate itself.
func TestAdoptWayBackIsSeenWaitingBeforeTheGateCloses(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	h.begin()
	if err := h.g.Arm(ctx, h.gate); err != nil {
		t.Fatal(err)
	}
	if h.table != "" || h.at(h.loadCall()) >= 0 {
		t.Fatal("arming closed the gate")
	}
	if !h.bootRule() || !h.loaded[AdoptBootRuleName] || h.timer != "waiting" || !h.enabled[AdoptBackUnit] {
		t.Fatalf("after Arm: rule %v read %v timer %q enabled %v", h.bootRule(), h.loaded[AdoptBootRuleName], h.timer, h.enabled)
	}
	order := []string{"nft -c -f", "systemctl enable " + AdoptBackUnit, "systemctl start " + AdoptDeadlineUnit, "systemctl show " + AdoptDeadlineUnit}
	for i := 1; i < len(order); i++ {
		if a, b := h.at(order[i-1]), h.at(order[i]); a < 0 || b < 0 || a >= b {
			t.Errorf("%q (%d) does not come before %q (%d)", order[i-1], a, order[i], b)
		}
	}
	n := len(h.calls)
	if err := h.g.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	seen, loaded := -1, -1
	for i, c := range h.calls[n:] {
		if strings.HasPrefix(c, "systemctl show "+AdoptDeadlineUnit) {
			seen = i
		}
		if c == h.loadCall() {
			loaded = i
		}
	}
	if seen < 0 || loaded < 0 || seen >= loaded {
		t.Fatalf("the deadline was read at %d and the gate loaded at %d: %q", seen, loaded, h.calls[n:])
	}
	if h.table != h.gateFile() || h.table == "" {
		t.Fatal("the loaded gate is not gate.nft")
	}
	if h.at("systemctl disable") >= 0 || h.at("systemctl stop") >= 0 {
		t.Fatal("something was removed before there is a result")
	}
}

// Every way the way back can fail to be armed keeps the gate open. Mutation: any one check of Armed or of CloseGate removed fails its row.
func TestAdoptGateStaysOpenUnlessTheWayBackIsArmed(t *testing.T) {
	remove := func(t *testing.T, file string) {
		t.Helper()
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, file, text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		spoil func(t *testing.T, h *adoptHost)
		want  error
	}{
		"the deadline elapsed":           {func(_ *testing.T, h *adoptHost) { h.timer = "elapsed" }, ErrAdoptNotArmed},
		"the deadline runs the way back": {func(_ *testing.T, h *adoptHost) { h.timer = "running" }, ErrAdoptNotArmed},
		"the deadline is stopped":        {func(_ *testing.T, h *adoptHost) { h.timer = "" }, ErrAdoptNotArmed},
		// The timer waits, but not for what its file names: systemd holds an older file, or counts OnBootSec from another start.
		"the deadline waits for another time": {func(_ *testing.T, h *adoptHost) { h.next += time.Hour }, ErrAdoptNotArmed},
		"the deadline's file is not the tool's": {func(t *testing.T, h *adoptHost) {
			write(t, h.g.Paths.unit(AdoptDeadlineUnit), "[Timer]\nOnActiveSec=10min\n")
		}, ErrAdoptNotArmed},
		"the way back is not enabled":   {func(_ *testing.T, h *adoptHost) { delete(h.enabled, AdoptBackUnit) }, ErrAdoptNotArmed},
		"no boot rule":                  {func(t *testing.T, h *adoptHost) { remove(t, h.g.Paths.bootRuleFile()) }, ErrAdoptNotArmed},
		"another boot rule":             {func(t *testing.T, h *adoptHost) { write(t, h.g.Paths.bootRuleFile(), "[Service]\n") }, ErrAdoptNotArmed},
		"systemd has not read the rule": {func(_ *testing.T, h *adoptHost) { delete(h.loaded, AdoptBootRuleName) }, ErrAdoptNotArmed},
		"no copy of the tool":           {func(t *testing.T, h *adoptHost) { remove(t, h.g.Paths.Tool()) }, ErrAdoptNotArmed},
		// nft takes the next three, so only the look at the text refuses them.
		"the gate's file is empty":                   {func(t *testing.T, h *adoptHost) { write(t, h.g.Paths.gateFile(), "") }, ErrAdoptNotArmed},
		"the gate's file ends after its delete line": {func(t *testing.T, h *adoptHost) { write(t, h.g.Paths.gateFile(), AdoptGateDelete()) }, ErrAdoptNotArmed},
		"a chain of the gate's file drops nothing": {func(t *testing.T, h *adoptHost) {
			write(t, h.g.Paths.gateFile(), strings.ReplaceAll(h.gateFile(), "tcp dport { 80, 443 } drop", "tcp dport { 80, 443 } accept"))
		}, ErrAdoptNotArmed},
		"the run has its result":    {func(t *testing.T, h *adoptHost) { decide(t, h, hostlock.AdoptReverted) }, ErrAdoptNotRunning},
		"the run's file is damaged": {func(t *testing.T, h *adoptHost) { write(t, h.g.State.Path(), "{") }, ErrAdoptNotRunning},
		"the run's file is gone":    {func(t *testing.T, h *adoptHost) { remove(t, h.g.State.Path()) }, ErrAdoptNotRunning},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newAdoptHost(t)
			h.begin()
			if err := h.g.Arm(context.Background(), h.gate); err != nil {
				t.Fatal(err)
			}
			c.spoil(t, h)
			if err := h.g.CloseGate(context.Background()); !errors.Is(err, c.want) {
				t.Errorf("CloseGate: %v, want %v", err, c.want)
			}
			if h.table != "" || h.at(h.loadCall()) >= 0 {
				t.Error("the gate was closed")
			}
		})
	}
}

func decide(t *testing.T, h *adoptHost, result string) {
	t.Helper()
	if err := update(h.g.State, func(a *AdoptState) { a.Result = result }); err != nil {
		t.Fatal(err)
	}
}

// The deadline is ten minutes after the run was armed and stays there: over a daemon-reload of the takeover or of somebody else, over a
// second Arm and over a rewrite of the units. Mutations: OnActiveSec in the timer (the reload moves it); Arm or InstallUnits rendering a
// new time on each call.
func TestAdoptDeadlineDoesNotMove(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	h.begin()
	armedAt := h.now
	if err := h.g.Arm(ctx, h.gate); err != nil {
		t.Fatal(err)
	}
	// Ten minutes, rounded up to the next whole second.
	want := (armedAt + 10*time.Minute).Truncate(time.Second) + time.Second
	stays := func(after string) {
		t.Helper()
		if h.timer != "waiting" || h.next != want {
			t.Fatalf("after %s: timer %q elapses at %v, want %v", after, h.timer, h.next, want)
		}
	}
	stays("Arm")
	h.now += 4 * time.Minute
	h.daemonReload()
	stays("a daemon-reload")
	h.now += time.Minute
	if err := h.g.Arm(ctx, h.gate); err != nil {
		t.Fatal(err)
	}
	stays("a second Arm")
	h.now += time.Minute
	if err := h.g.InstallUnits(ctx); err != nil {
		t.Fatal(err)
	}
	stays("InstallUnits")
	if err := h.g.StartBack(ctx); err != nil {
		t.Fatal(err)
	}
	stays("StartBack")
}

// A time written for another run, or before a reboot, is not taken over. Mutations: Arm keeping the written time whatever run it names,
// which makes the next run's deadline fire at once; Arm without its upper bound, which after a reboot waits out the old uptime.
func TestAdoptDeadlineIsOfThisRunAndThisBoot(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		run string
		// at is the time on the disk when Arm is called, ahead of now.
		ahead time.Duration
		keeps bool
	}{
		"this run":                 {"r1", 3 * time.Minute, true},
		"this run, passed":         {"r1", -3 * time.Minute, true},
		"an earlier run":           {"r0", -3 * time.Hour, false},
		"the units of prepare":     {"", 3 * time.Minute, false},
		"this run, another boot":   {"r1", 40 * 24 * time.Hour, false},
		"just over ten minutes on": {"r1", 10*time.Minute + 2*time.Second, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdoptHost(t)
			h.begin()
			on := (h.now + c.ahead).Truncate(time.Second)
			if err := os.WriteFile(h.g.Paths.unit(AdoptDeadlineUnit), []byte(RenderAdoptDeadline(c.run, on)), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := h.g.deadlineFor("r1")
			if err != nil {
				t.Fatal(err)
			}
			latest := (h.now + 10*time.Minute).Truncate(time.Second) + time.Second
			want := latest
			if c.keeps {
				want = on
			}
			if got != want {
				t.Errorf("the deadline is at %v, want %v", got, want)
			}
			// Arm writes what deadlineFor says.
			if err := h.g.Arm(ctx, h.gate); err != nil {
				t.Fatal(err)
			}
			if run, at, ok := h.g.writtenDeadline(); !ok || run != "r1" || at != want {
				t.Errorf("written: run %q at %v ok %v", run, at, ok)
			}
		})
	}
}

// The clock of the deadline and the words of systemd. Mutations: the second field of the uptime file read, the fraction dropped, a unit of
// a span left out, "infinity" read as a time.
func TestAdoptReadsUptimeAndSystemdSpans(t *testing.T) {
	file := filepath.Join(t.TempDir(), "uptime")
	for text, want := range map[string]time.Duration{"93784.52 187000.11\n": 93784*time.Second + 520*time.Millisecond, "": 0, "soon 1\n": 0, "-4 1\n": 0, "NaN 1\n": 0, "1e30 1\n": 0} {
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := readUptime(file)
		if (err == nil) != (want != 0) || (got-want).Abs() > time.Millisecond {
			t.Errorf("uptime %q: %v, %v", text, got, err)
		}
	}
	day := 24 * time.Hour
	for text, want := range map[string]time.Duration{
		"10min":                   10 * time.Minute,
		"1d 2h 10min 3.5s":        day + 2*time.Hour + 10*time.Minute + 3500*time.Millisecond,
		"1month 2w 3d 4h 5min 6s": 2629800*time.Second + 17*day + 4*time.Hour + 5*time.Minute + 6*time.Second,
		"1y 500ms 3us":            31557600*time.Second + 500*time.Millisecond + 3*time.Microsecond,
		"infinity":                0,
		"0":                       0,
		"":                        0,
		"3 fortnights":            0,
		"5parsecs":                0,
	} {
		got, ok := parseSpan(text)
		if ok != (want != 0) || (got-want).Abs() > time.Microsecond {
			t.Errorf("span %q: %v, %v; want %v", text, got, ok, want)
		}
	}
}

// Without an open run nothing is armed: a rule and a deadline over no run would send the way back at a panel nobody touched. Mutation: Arm
// without its look at adopt.json.
func TestAdoptArmNeedsAnOpenRun(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	if err := h.g.Arm(ctx, h.gate); !errors.Is(err, ErrAdoptNotRunning) {
		t.Fatalf("%v", err)
	}
	if len(h.calls) != 0 || h.bootRule() || h.gateFile() != "" {
		t.Fatalf("something was done: %q", h.calls)
	}
	// A timer left over in the elapsed state is not started again by a start, so arming is refused instead of closing without a deadline.
	h.begin()
	h.timer = "elapsed"
	if err := h.g.Arm(ctx, h.gate); !errors.Is(err, ErrAdoptNotArmed) {
		t.Fatalf("%v", err)
	}
}

// protection is what stands between a cut run and an open panel.
func protection(h *adoptHost) [4]bool {
	return [4]bool{h.bootRule(), h.table != "", h.timer == "waiting", h.enabled[AdoptBackUnit]}
}

// Nothing is removed before the result is written: not with an open run, not over a damaged file and not over a lost one. Mutations: OpenGate,
// RemoveUnits or StandDown without its check.
func TestAdoptNothingIsRemovedBeforeTheResult(t *testing.T) {
	ctx := context.Background()
	for name, spoil := range map[string]func(h *adoptHost) error{
		"open":    func(*adoptHost) error { return nil },
		"damaged": func(h *adoptHost) error { return os.WriteFile(h.g.State.Path(), []byte(`{"result":"adopted"`), 0o600) },
		"unknown": func(h *adoptHost) error {
			return os.WriteFile(h.g.State.Path(), []byte(`{"run":"r1","result":"committed","finished_at":"`+adoptT2+`"}`), 0o600)
		},
		"lost": func(h *adoptHost) error { return os.Remove(h.g.State.Path()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newAdoptHost(t)
			h.begin()
			if err := h.g.Arm(ctx, h.gate); err != nil {
				t.Fatal(err)
			}
			if err := h.g.CloseGate(ctx); err != nil {
				t.Fatal(err)
			}
			if err := spoil(h); err != nil {
				t.Fatal(err)
			}
			if err := h.g.OpenGate(ctx); !errors.Is(err, ErrAdoptUndecided) {
				t.Errorf("OpenGate: %v", err)
			}
			if err := h.g.RemoveUnits(ctx); !errors.Is(err, ErrAdoptRunOpen) {
				t.Errorf("RemoveUnits: %v", err)
			}
			if err := h.g.StandDown(ctx); !errors.Is(err, ErrAdoptRunOpen) {
				t.Errorf("StandDown: %v", err)
			}
			if got := protection(h); got != [4]bool{true, true, true, true} {
				t.Errorf("rule, gate, deadline, way back: %v", got)
			}
		})
	}
}

// The finish opens in the order of 9: the rule, then the gate, then the deadline; the way back stays enabled until the run is finished.
// Mutations: the gate removed first (a boot between would load it again), no daemon-reload after the rule, the unit disabled here.
func TestAdoptOpenGateOrder(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	h.begin()
	if err := h.g.Arm(ctx, h.gate); err != nil {
		t.Fatal(err)
	}
	if err := h.g.CloseGate(ctx); err != nil {
		t.Fatal(err)
	}
	decide(t, h, hostlock.AdoptAdopted)
	ruleAtDelete := true
	h.g.cut = func(step string) error {
		if step == "delete the gate" {
			ruleAtDelete = h.bootRule() || h.loaded[AdoptBootRuleName]
		}
		return nil
	}
	n := len(h.calls)
	if err := h.g.OpenGate(ctx); err != nil {
		t.Fatal(err)
	}
	if ruleAtDelete {
		t.Error("the gate was removed while systemd still held the boot rule")
	}
	h.calls = h.calls[n:]
	if a, b, c := h.at("systemctl daemon-reload"), h.at("nft -f -"), h.at("systemctl stop "+AdoptDeadlineUnit); a < 0 || a >= b || b >= c {
		t.Errorf("reload %d, delete %d, stop %d: %q", a, b, c, h.calls)
	}
	if got := protection(h); got != [4]bool{false, false, false, true} {
		t.Errorf("rule, gate, deadline, way back: %v", got)
	}
}

// ReloadGate is the way back's alone. Mutations: it closes the panel again after a result, or over nothing at all; or it refuses when the
// deadline that started the way back has elapsed.
func TestAdoptReloadGateOnlyOnTheWayBack(t *testing.T) {
	ctx := context.Background()
	armed := func(t *testing.T) *adoptHost {
		h := newAdoptHost(t)
		h.begin()
		if err := h.g.Arm(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		return h
	}
	t.Run("a broken gate file of an open run is repaired", func(t *testing.T) {
		h := armed(t)
		h.timer = "running"
		if err := os.WriteFile(h.g.Paths.gateFile(), []byte("not nft"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := h.g.ReloadGate(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		if h.table == "" || h.gateFile() != RenderAdoptGate(h.gate) {
			t.Fatal("the gate was not written anew and loaded")
		}
		h.reboot()
		if !h.dockerUp || h.table == "" {
			t.Fatal("Docker does not start behind the repaired gate")
		}
	})
	t.Run("a lost file with the boot rule", func(t *testing.T) {
		h := armed(t)
		if err := os.Remove(h.g.State.Path()); err != nil {
			t.Fatal(err)
		}
		if err := h.g.ReloadGate(ctx, h.gate); err != nil || h.table == "" {
			t.Fatalf("%v, table %q", err, h.table)
		}
	})
	for _, result := range []string{hostlock.AdoptAdopted, hostlock.AdoptReverted} {
		t.Run("decided "+result, func(t *testing.T) {
			h := armed(t)
			decide(t, h, result)
			if err := h.g.ReloadGate(ctx, h.gate); !errors.Is(err, ErrAdoptNotRunning) || h.table != "" {
				t.Fatalf("%v, table %q", err, h.table)
			}
		})
	}
	t.Run("nothing recorded", func(t *testing.T) {
		h := newAdoptHost(t)
		if err := h.g.ReloadGate(ctx, h.gate); !errors.Is(err, ErrAdoptNotRunning) || h.table != "" {
			t.Fatalf("%v, table %q", err, h.table)
		}
	})
}

// A gate that did not reach the kernel as written is not taken for closed. Mutation: loadGate without the read back.
func TestAdoptCloseGateReadsTheGateBack(t *testing.T) {
	for _, refused := range []string{"nft -f", "nft list chain inet ctrlz_gate input"} {
		h := newAdoptHost(t)
		h.begin()
		if err := h.g.Arm(context.Background(), h.gate); err != nil {
			t.Fatal(err)
		}
		h.refuse = refused
		if err := h.g.CloseGate(context.Background()); !errors.Is(err, ErrAdoptGate) {
			t.Errorf("%s refused: %v", refused, err)
		}
	}
}

var errKill = errors.New("killed here")

// forward is the guard's part of a run that succeeds (6.3 steps 2 to 4, and 9), with the writes of adopt.json between as steps of their own.
func (h *adoptHost) forward() error {
	ctx := context.Background()
	for _, step := range []func() error{
		func() error {
			if err := h.g.at("open the run"); err != nil {
				return err
			}
			rule, err := h.g.BootRule()
			if err != nil {
				return err
			}
			return h.g.State.Begin(ctx, newAdoptRun("r1"), rule)
		},
		func() error { return h.g.Arm(ctx, h.gate) },
		func() error { return h.g.CloseGate(ctx) },
		func() error { return h.write("write stopped_at", func(a *AdoptState) { a.StoppedAt = adoptT1 }) },
		func() error {
			return h.write("write the commit", func(a *AdoptState) { a.Result = hostlock.AdoptAdopted })
		},
		func() error { return h.g.OpenGate(ctx) },
		func() error { return h.write("write finished_at", func(a *AdoptState) { a.FinishedAt = adoptT2 }) },
		func() error { return h.g.StandDown(ctx) },
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// recover is what the back unit does with the decision table (6.4), the guard's part of it.
func (h *adoptHost) recover() {
	t, ctx := h.t, context.Background()
	t.Helper()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := h.g.Verdict()
	ok(err)
	switch v.Action {
	case AdoptRevert:
		if !v.OldUntouched {
			ok(h.g.ReloadGate(ctx, h.gate))
		}
		ok(update(h.g.State, func(a *AdoptState) { a.Result, a.Code = hostlock.AdoptReverted, "killed" }))
		fallthrough
	case AdoptFinish:
		ok(h.g.OpenGate(ctx))
		ok(update(h.g.State, func(a *AdoptState) { a.FinishedAt = adoptT3 }))
		ok(h.g.StandDown(ctx))
	case AdoptNothing:
		ok(h.g.StandDown(ctx))
	default:
		t.Fatalf("the table asks for a person: %s", v.Say)
	}
}

// between is what must hold between any two steps of a run.
func (h *adoptHost) between(step string) {
	f := h.g.State.Load()
	rule := h.bootRule()
	st := f.State
	bad := func(what string) {
		h.t.Errorf("before %q: %s (rule %v, gate %v, deadline %q, enabled %v)", step, what, rule, h.table != "", h.timer, h.enabled[AdoptBackUnit])
	}
	if rule && !strings.Contains(h.gateFile(), "table inet ctrlz_gate {") {
		bad("a boot rule without its gate file")
	}
	if h.table != "" && st.Result == "" && !(rule && h.loaded[AdoptBootRuleName] && h.timer == "waiting" && h.enabled[AdoptBackUnit]) {
		bad("the gate is closed and the way back is not armed")
	}
	if st.StoppedAt != "" && st.Result == "" && (h.table == "" || !rule) {
		bad("the old stack is stopped and the panel is not closed")
	}
	if f.Finished && (rule || h.table != "") {
		bad("a finished run still closes the panel")
	}
}

// ended is the state of a host after a run is over, however it got there.
func (h *adoptHost) ended(result string) {
	h.t.Helper()
	if got := protection(h); got != [4]bool{} || h.timer != "" || h.loaded[AdoptBootRuleName] {
		h.t.Errorf("left over: rule, gate, deadline, way back %v, timer %q", got, h.timer)
	}
	if h.job == "failed" {
		h.t.Error("the job stays failed, which the next check refuses")
	}
	f := h.g.State.Load()
	switch {
	case result == "" && f.Exists:
		h.t.Errorf("a run is recorded: %+v", f.State)
	case result != "" && (!f.Finished || f.State.Result != result):
		h.t.Errorf("finished %v, result %q, want %q", f.Finished, f.State.Result, result)
	}
}

// A run killed between any two of its steps ends in one of the two ends and leaves nothing closed, with and without a reboot after the kill;
// after a reboot Docker is behind the gate or down whenever the old stack had been stopped and there is no result (F9, F11). Mutations: the
// boot rule written before gate.nft, the gate loaded before the deadline waits, the rule or the gate removed before the result, finished_at
// before the gate is open.
func TestAdoptKilledBetweenAnyTwoSteps(t *testing.T) {
	// A run that nothing cuts, for the number of places it can be killed at.
	dry := newAdoptHost(t)
	steps := 0
	dry.g.cut = func(step string) error {
		dry.between(step)
		steps++
		return nil
	}
	if err := dry.forward(); err != nil {
		t.Fatal(err)
	}
	dry.ended(hostlock.AdoptAdopted)
	// Far fewer would mean the seam no longer covers the steps.
	if steps < 40 {
		t.Fatalf("only %d steps", steps)
	}
	for k := 1; k <= steps; k++ {
		for _, reboot := range []bool{false, true} {
			t.Run(fmt.Sprintf("step %d reboot %v", k, reboot), func(t *testing.T) {
				// The writes wait for the disk far longer than they work.
				t.Parallel()
				killAt(t, k, reboot)
			})
		}
	}
}

func killAt(t *testing.T, k int, reboot bool) {
	h := newAdoptHost(t)
	n, at := 0, ""
	h.g.cut = func(step string) error {
		h.between(step)
		if n++; n == k {
			at = step
			return errKill
		}
		return nil
	}
	if err := h.forward(); !errors.Is(err, errKill) {
		t.Fatalf("the run was not cut: %v", err)
	}
	h.g.cut = nil
	f := h.g.State.Load()
	want := f.State.Result
	if f.Exists && want == "" {
		want = hostlock.AdoptReverted
	}
	if reboot {
		h.reboot()
		if f.State.StoppedAt != "" && f.State.Result == "" {
			if h.dockerUp && h.table == "" {
				t.Errorf("before %q: Docker came up open after a reboot", at)
			}
			if !h.enabled[AdoptBackUnit] {
				t.Errorf("before %q: nothing starts the way back at boot", at)
			}
		}
	}
	h.recover()
	h.ended(want)
	if t.Failed() {
		t.Logf("killed before %q: %q", at, h.calls)
	}
}

// Every function can be called again. Mutations: a second Arm that moves the deadline or fails; a second OpenGate that fails on what is gone;
// a finished run that can be closed again.
func TestAdoptStepsCanBeRepeated(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	h.begin()
	twice := func(name string, f func() error) {
		t.Helper()
		for i := 1; i <= 2; i++ {
			if err := f(); err != nil {
				t.Fatalf("%s, call %d: %v", name, i, err)
			}
		}
	}
	twice("InstallUnits", func() error { return h.g.InstallUnits(ctx) })
	twice("Arm", func() error { return h.g.Arm(ctx, h.gate) })
	twice("CloseGate", func() error { return h.g.CloseGate(ctx) })
	twice("ReloadGate", func() error { return h.g.ReloadGate(ctx, h.gate) })
	decide(t, h, hostlock.AdoptReverted)
	twice("OpenGate", func() error { return h.g.OpenGate(ctx) })
	if err := update(h.g.State, func(a *AdoptState) { a.FinishedAt = adoptT2 }); err != nil {
		t.Fatal(err)
	}
	twice("StandDown", func() error { return h.g.StandDown(ctx) })
	h.ended(hostlock.AdoptReverted)
	for name, f := range map[string]func() error{
		"Arm":        func() error { return h.g.Arm(ctx, h.gate) },
		"CloseGate":  func() error { return h.g.CloseGate(ctx) },
		"ReloadGate": func() error { return h.g.ReloadGate(ctx, h.gate) },
	} {
		if err := f(); !errors.Is(err, ErrAdoptNotRunning) {
			t.Errorf("%s after the end: %v", name, err)
		}
	}
	h.ended(hostlock.AdoptReverted)
}

// A finished run whose finish left the rule or the gate behind is cleared when the way back stands down, so no boot closes the panel again.
// Mutations: StandDown that only disables the unit; OpenGate refusing a finished file because another field of it does not read, which
// leaves the way back failing for ever over a run that the lock calls closed.
func TestAdoptStandDownClearsAFinishedRun(t *testing.T) {
	ctx := context.Background()
	for name, handRepair := range map[string]bool{"as written": false, "a field of another type": true} {
		t.Run(name, func(t *testing.T) {
			h := newAdoptHost(t)
			h.begin()
			if err := h.g.Arm(ctx, h.gate); err != nil {
				t.Fatal(err)
			}
			if err := h.g.CloseGate(ctx); err != nil {
				t.Fatal(err)
			}
			if err := update(h.g.State, func(a *AdoptState) { a.Result, a.FinishedAt = hostlock.AdoptAdopted, adoptT2 }); err != nil {
				t.Fatal(err)
			}
			if handRepair {
				body := strings.Replace(h.read(h.g.State.Path()), `"step":2`, `"step":"2"`, 1)
				if err := os.WriteFile(h.g.State.Path(), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				if f := h.g.State.Load(); !f.Finished || f.Problem == nil {
					t.Fatalf("the row is not what it says: %+v", f)
				}
			}
			if err := h.g.StandDown(ctx); err != nil {
				t.Fatal(err)
			}
			if got := protection(h); got != [4]bool{} {
				t.Errorf("rule, gate, deadline, way back: %v", got)
			}
		})
	}
}

var errNoSpace = errors.New("no space left on device")

// noSpace makes every write of the guard fail, as a full disk does, and counts the tries.
func (h *adoptHost) noSpace() *int {
	tries := new(int)
	h.g.replace = func(string, string, []byte, os.FileMode, func(string) error) error {
		*tries++
		return errNoSpace
	}
	return tries
}

// The gate of the way back needs no free space: a full disk is what started it (F3), and the step that frees the disk comes later.
// Mutations: gate.nft written although it holds the text; the write's error returned although a gate is on the disk; a file that is no gate
// loaded in the place of one that can not be written.
func TestAdoptReloadGateOnAFullDisk(t *testing.T) {
	ctx := context.Background()
	closed := func(t *testing.T) *adoptHost {
		h := newAdoptHost(t)
		h.begin()
		if err := h.g.Arm(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		if err := h.g.CloseGate(ctx); err != nil {
			t.Fatal(err)
		}
		// A reboot empties the kernel, so the load below is what puts the gate back.
		h.table = ""
		return h
	}
	t.Run("the file holds the text", func(t *testing.T) {
		h := closed(t)
		tries := h.noSpace()
		if err := h.g.ReloadGate(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		if *tries != 0 || h.table != h.gateFile() || h.table == "" {
			t.Fatalf("%d writes, table %q", *tries, h.table)
		}
	})
	t.Run("another gate is on the disk", func(t *testing.T) {
		h := closed(t)
		tries := h.noSpace()
		// The way back without the probe addresses.
		if err := h.g.ReloadGate(ctx, GateInput{}); err != nil {
			t.Fatal(err)
		}
		if *tries != 1 || h.table != h.gateFile() || h.table == "" {
			t.Fatalf("%d writes, table %q", *tries, h.table)
		}
		h.reboot()
		if !h.dockerUp || h.table == "" {
			t.Fatal("Docker does not start behind the gate that is there")
		}
	})
	for name, text := range map[string]string{"empty": "", "only the delete lines": AdoptGateDelete(), "no nft": "not nft", "gone": "-"} {
		t.Run("the file is "+name, func(t *testing.T) {
			h := closed(t)
			var err error
			if text == "-" {
				err = os.Remove(h.g.Paths.gateFile())
			} else {
				err = os.WriteFile(h.g.Paths.gateFile(), []byte(text), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			h.noSpace()
			n := len(h.calls)
			if err := h.g.ReloadGate(ctx, h.gate); !errors.Is(err, errNoSpace) {
				t.Fatalf("%v, want the write's error", err)
			}
			for _, c := range h.calls[n:] {
				if c == h.loadCall() {
					t.Fatal("a file that is no gate was loaded")
				}
			}
		})
	}
}

// "adopt back" typed by hand starts the way back on a full disk: the units are installed, so nothing has to be written. Mutations: a unit
// rewritten although its bytes are right; a failed rewrite stopping the start of a unit that is there.
func TestAdoptStartBackOnAFullDisk(t *testing.T) {
	ctx := context.Background()
	armed := func(t *testing.T) *adoptHost {
		h := newAdoptHost(t)
		h.begin()
		if err := h.g.Arm(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		return h
	}
	t.Run("the units are right", func(t *testing.T) {
		h := armed(t)
		tries := h.noSpace()
		if err := h.g.StartBack(ctx); err != nil {
			t.Fatal(err)
		}
		if *tries != 0 || h.tries != 1 {
			t.Fatalf("%d writes, %d starts", *tries, h.tries)
		}
	})
	t.Run("a unit differs and can not be written", func(t *testing.T) {
		h := armed(t)
		if err := os.WriteFile(h.g.Paths.unit(AdoptBackUnit), []byte("[Service]\nExecStart=/bin/true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		tries := h.noSpace()
		if err := h.g.StartBack(ctx); err != nil {
			t.Fatal(err)
		}
		if *tries != 1 || h.tries != 1 {
			t.Fatalf("%d writes, %d starts", *tries, h.tries)
		}
	})
	t.Run("there is no unit and none can be written", func(t *testing.T) {
		h := newAdoptHost(t)
		h.begin()
		h.noSpace()
		err := h.g.StartBack(ctx)
		var ee *ExitError
		if !errors.Is(err, errNoSpace) || !errors.As(err, &ee) || h.tries != 0 {
			t.Fatalf("%v, %d starts", err, h.tries)
		}
	})
}

// "adopt back" typed by hand starts the unit only when there is something to do and a program to do it. A unit written over a removed
// copy of the tool fails and is tried every five minutes until a reboot. Mutations: StartBack without its look at the table, or without
// its look at the tool; the units written before either look.
func TestAdoptStartBackNeedsSomethingToGoBackFrom(t *testing.T) {
	ctx := context.Background()
	noTool := func(h *adoptHost) error { return os.Remove(h.g.Paths.Tool()) }
	open := func(h *adoptHost) error {
		h.begin()
		return nil
	}
	over := func(h *adoptHost) error {
		h.begin()
		return update(h.g.State, func(a *AdoptState) { a.Result, a.FinishedAt = hostlock.AdoptAdopted, adoptT2 })
	}
	for name, c := range map[string][]func(h *adoptHost) error{
		"nothing recorded": {},
		"a finished run":   {over},
		"after cleanup":    {over, noTool},
		"a damaged file, no boot rule": {func(h *adoptHost) error {
			h.begin()
			return os.WriteFile(h.g.State.Path(), []byte("{"), 0o600)
		}},
		"an open run without the copy of the tool":        {open, noTool},
		"an open run with no program at the tool's place": {open, noTool, func(h *adoptHost) error { return os.Mkdir(h.g.Paths.Tool(), 0o755) }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdoptHost(t)
			for _, set := range c {
				if err := set(h); err != nil {
					t.Fatal(err)
				}
			}
			if err := h.g.StartBack(ctx); !errors.Is(err, ErrAdoptNoWayBack) {
				t.Errorf("%v, want ErrAdoptNoWayBack", err)
			}
			if len(h.calls) != 0 || h.tries != 0 || h.there(AdoptBackUnit) {
				t.Errorf("something was done: %d starts, %q", h.tries, h.calls)
			}
		})
	}
	// A cut finish is something to do.
	h := newAdoptHost(t)
	h.begin()
	decide(t, h, hostlock.AdoptAdopted)
	if err := h.g.StartBack(ctx); err != nil || h.tries != 1 {
		t.Fatalf("a cut finish: %v, %d starts", err, h.tries)
	}
}

// Without the copy of the tool nothing is armed and no run is started: the way back could not run, and the boot rule would close the panel
// at the next boot with nothing to end it. Mutations: Arm or StartJob without the look, or with it after the first effect.
func TestAdoptNothingStartsWithoutTheTool(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	if err := os.Remove(h.g.Paths.Tool()); err != nil {
		t.Fatal(err)
	}
	if err := h.g.StartJob(ctx); err == nil {
		t.Error("a run was started")
	}
	h.begin()
	if err := h.g.Arm(ctx, h.gate); !errors.Is(err, ErrAdoptNotArmed) {
		t.Errorf("Arm: %v", err)
	}
	if len(h.calls) != 0 || h.bootRule() || h.gateFile() != "" || h.there(AdoptBackUnit) {
		t.Errorf("something was done: %q", h.calls)
	}
}

// A run that goes back leaves no unit in the failed state, which the next `adopt check` would refuse (3, item 16). A stop does not clear
// it. Mutations: StandDown or RemoveUnits without reset-failed; RemoveUnits asking for it after the files are gone.
func TestAdoptNoFailedUnitStays(t *testing.T) {
	ctx := context.Background()
	failed := func(t *testing.T) *adoptHost {
		h := newAdoptHost(t)
		if err := h.g.StartJob(ctx); err != nil {
			t.Fatal(err)
		}
		h.begin()
		if err := h.g.Arm(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		if err := h.g.StopJob(ctx); err != nil || h.job != "failed" {
			t.Fatalf("%v, job %q", err, h.job)
		}
		return h
	}
	t.Run("after the way back", func(t *testing.T) {
		h := failed(t)
		h.recover()
		h.ended(hostlock.AdoptReverted)
		if h.at("systemctl reset-failed "+AdoptJobUnit) < 0 {
			t.Errorf("%q", h.calls)
		}
	})
	t.Run("at cleanup", func(t *testing.T) {
		h := failed(t)
		decide(t, h, hostlock.AdoptReverted)
		if err := h.g.OpenGate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := update(h.g.State, func(a *AdoptState) { a.FinishedAt = adoptT2 }); err != nil {
			t.Fatal(err)
		}
		if err := h.g.RemoveUnits(ctx); err != nil {
			t.Fatal(err)
		}
		if h.job == "failed" {
			t.Error("the job stays failed")
		}
		if reset, gone := h.at("systemctl reset-failed "+AdoptJobUnit), len(h.calls)-1; reset < 0 || reset >= gone {
			t.Errorf("reset at %d of %d: %q", reset, gone, h.calls)
		}
	})
}

// cleanup takes the units off after a run, and after a prepare that was never started, and can be cut anywhere. Mutations: a unit left in
// place, no daemon-reload, the removal refused when there never was a run.
func TestAdoptRemoveUnits(t *testing.T) {
	ctx := context.Background()
	units := []string{AdoptJobUnit, AdoptBackUnit, AdoptDeadlineUnit}
	gone := func(t *testing.T, h *adoptHost) {
		t.Helper()
		for _, u := range units {
			if h.there(u) || h.loaded[u] {
				t.Errorf("%s stayed", u)
			}
		}
		if h.enabled[AdoptBackUnit] || h.timer != "" {
			t.Errorf("enabled %v, timer %q", h.enabled, h.timer)
		}
	}
	t.Run("never started", func(t *testing.T) {
		h := newAdoptHost(t)
		if err := h.g.InstallUnits(ctx); err != nil {
			t.Fatal(err)
		}
		for _, u := range units {
			if !h.loaded[u] {
				t.Fatalf("%s was not installed", u)
			}
		}
		if len(h.enabled) != 0 || h.timer != "" || h.bootRule() {
			t.Fatal("installing the units armed something")
		}
		for range 2 {
			if err := h.g.RemoveUnits(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gone(t, h)
	})
	for k := 1; ; k++ {
		h := newAdoptHost(t)
		h.begin()
		if err := h.g.Arm(ctx, h.gate); err != nil {
			t.Fatal(err)
		}
		decide(t, h, hostlock.AdoptReverted)
		if err := h.g.OpenGate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := update(h.g.State, func(a *AdoptState) { a.FinishedAt = adoptT2 }); err != nil {
			t.Fatal(err)
		}
		n := 0
		h.g.cut = func(string) error {
			if n++; n == k {
				return errKill
			}
			return nil
		}
		err := h.g.RemoveUnits(ctx)
		if err != nil && !errors.Is(err, errKill) {
			t.Fatalf("kill %d: %v", k, err)
		}
		h.g.cut = nil
		if err := h.g.RemoveUnits(ctx); err != nil {
			t.Fatalf("after kill %d: %v", k, err)
		}
		gone(t, h)
		if n < k {
			break
		}
	}
}

// The run and the way back are started without waiting; a second run is not started over an open one. Mutation: `start` without --no-block, and
// StartJob without its look at the table.
func TestAdoptStartJobAndBack(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	if err := h.g.StartJob(ctx); err != nil {
		t.Fatal(err)
	}
	if h.at("systemctl start --no-block "+AdoptJobUnit) < 0 || h.job != "activating" {
		t.Fatalf("%q", h.calls)
	}
	h.begin()
	if err := h.g.StartJob(ctx); !errors.Is(err, ErrAdoptRunOpen) {
		t.Fatalf("a second job: %v", err)
	}
	if err := h.g.StartBack(ctx); err != nil {
		t.Fatal(err)
	}
	if h.at("systemctl start --no-block "+AdoptBackUnit) < 0 || h.tries != 1 {
		t.Fatalf("%d starts, %q", h.tries, h.calls)
	}
	// A try that runs is left to run. Mutation: restart in every state, which kills it.
	if err := h.g.StartBack(ctx); err != nil {
		t.Fatal(err)
	}
	if h.tries != 1 || h.at("systemctl restart") >= 0 {
		t.Fatalf("a running try: %d starts, %q", h.tries, h.calls)
	}
	// Between two tries systemd holds a start back until the wait is over. Mutation: start in every state, which does nothing here.
	h.back = "auto-restart"
	if err := h.g.StartBack(ctx); err != nil {
		t.Fatal(err)
	}
	if h.tries != 2 || h.at("systemctl restart --no-block "+AdoptBackUnit) < 0 {
		t.Fatalf("a waiting unit: %d starts, %q", h.tries, h.calls)
	}
}

// Step 1 of the way back: the run is killed, not asked, and read back as dead. Mutations: a stop without the kill, no read back.
func TestAdoptStopJobKillsAndReadsBack(t *testing.T) {
	ctx := context.Background()
	h := newAdoptHost(t)
	if err := h.g.StopJob(ctx); err != nil || h.at("systemctl kill") >= 0 {
		t.Fatalf("a run that is not there: %v %q", err, h.calls)
	}
	h.job = "activating"
	if err := h.g.StopJob(ctx); err != nil {
		t.Fatal(err)
	}
	k, s := h.at("systemctl kill --signal=SIGKILL "+AdoptJobUnit), h.at("systemctl stop "+AdoptJobUnit)
	if k < 0 || s < k || h.job == "activating" {
		t.Fatalf("kill %d, stop %d, state %s", k, s, h.job)
	}
	h.job, h.immortal = "activating", true
	if err := h.g.StopJob(ctx); err == nil {
		t.Fatal("a run that goes on was taken for dead")
	}
}
