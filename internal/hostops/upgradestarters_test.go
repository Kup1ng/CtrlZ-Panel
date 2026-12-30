package hostops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// starterRun is the kit's runner with a systemd that knows the two units that start the firewall's run.
type starterRun struct {
	*upRun
	enabled, active map[string]bool
	startFails      bool
}

func (r *starterRun) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "systemctl" {
		return r.upRun.Run(ctx, name, args...)
	}
	u := args[len(args)-1]
	switch args[0] {
	case "is-enabled":
		if !r.enabled[u] {
			return nil, errors.New("not enabled")
		}
	case "is-active":
		if !r.active[u] {
			return nil, errors.New("not active")
		}
	case "start":
		r.k.tick("start " + u)
		if r.startFails {
			return nil, errors.New("failed")
		}
		r.active[u] = true
	}
	return nil, nil
}

// newStarterKit is a panel whose two units are enabled and were dropped at the last boot. Its ApplyHost enables every one of them, as
// the real one does.
func newStarterKit(t *testing.T) (*upKit, *starterRun) {
	k := newUpKit(t)
	r := &starterRun{upRun: &upRun{k: k}, enabled: map[string]bool{}, active: map[string]bool{}}
	for _, u := range firewallStarters() {
		r.enabled[u] = true
	}
	k.env.Run = r
	k.env.ApplyHost = func(context.Context, ApplyHostInput) error {
		k.tick("applyhost@" + k.link())
		for _, u := range firewallStarters() {
			r.enabled[u] = true
		}
		return nil
	}
	return k, r
}

func started(k *upKit) []string {
	var out []string
	for _, l := range k.log {
		if u, ok := strings.CutPrefix(l, "start "); ok {
			out = append(out, u)
		}
	}
	return out
}

// A release that repairs the two units reaches a panel that has been without them since its last boot: they start in the run, after
// the new files are in place. One that is at work is left as it is. Mutations: no start; a start before ApplyHost.
func TestUpgradeStartsADroppedFirewallStarter(t *testing.T) {
	k, r := newStarterKit(t)
	r.active["ctrlz-firewall.timer"] = true
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if got := started(k); !slices.Equal(got, []string{"ctrlz-firewall.path"}) {
		t.Fatalf("started %v", got)
	}
	if k.index("start ctrlz-firewall.path") < k.index("applyhost") {
		t.Errorf("started before the new unit files were in place:\n%s", strings.Join(k.log, "\n"))
	}
}

// A unit that does not start is a warning and nothing else. Mutations: the error ends the step; nothing is said.
func TestUpgradeWarnsWhenAStarterDoesNotStart(t *testing.T) {
	k, r := newStarterKit(t)
	r.startFails = true
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	for _, u := range firewallStarters() {
		if want := "warning: " + u + " is not active and did not start"; !strings.Contains(k.out.String(), want) {
			t.Errorf("no %q in\n%s", want, k.out)
		}
	}
}

// A unit a person disabled or masked is not started, although ApplyHost has enabled it again by then. Mutation: asking is-enabled
// after ApplyHost.
func TestUpgradeLeavesADisabledStarterStopped(t *testing.T) {
	k, r := newStarterKit(t)
	r.enabled["ctrlz-firewall.path"] = false
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if got := started(k); !slices.Equal(got, []string{"ctrlz-firewall.timer"}) {
		t.Fatalf("started %v", got)
	}
	if want := "ctrlz-firewall.path is not active and was not enabled before this step"; !strings.Contains(k.out.String(), want) {
		t.Errorf("no %q in\n%s", want, k.out)
	}
}
