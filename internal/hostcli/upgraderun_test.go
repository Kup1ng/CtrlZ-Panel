package hostcli

// The command line of the run in its unit (p7-admin-ops 10.11): `upgrade --status`, and who may run it.

import (
	"context"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// openRunView gives the showing of a run a state file of its own and a unit in the given state.
func openRunView(t *testing.T, st *hostops.UpgradeState, unit hostops.UpgradeUnitState) func(*hostops.UpgradeView) {
	t.Helper()
	store := hostops.UpgradeStateStore{Dir: t.TempDir()}
	if st != nil {
		if err := store.Write(st); err != nil {
			t.Fatal(err)
		}
	}
	return func(v *hostops.UpgradeView) {
		v.State, v.Log = store, store.Dir+"/upgrade.log"
		v.Unit = func(context.Context) (hostops.UpgradeUnitState, error) { return unit, nil }
		v.Current = func() (string, error) { return "26.11.0", nil }
	}
}

func openRun() *hostops.UpgradeState {
	return &hostops.UpgradeState{Run: "r1", Kind: "upgrade", From: "26.11.0", To: "26.12.0", StartedAt: "2026-12-04T12:00:00Z"}
}

// `upgrade --status` reads and shows; it takes no lock and no confirmation, and starts no program but the question to systemd.
// Mutations: 0 for an open run, an argument taken without a word, or a caller that is not root reading the state.
func TestUpgradeStatusCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		euid int
		st   *hostops.UpgradeState
		want int
		out  string
	}{
		{[]string{"upgrade", "--status"}, 0, nil, ExitOK, "no upgrade or rollback"},
		{[]string{"upgrade", "--status"}, 0, openRun(), hostops.UpgradeRunOpen, "26.11.0 to 26.12.0"},
		{[]string{"upgrade", "--status", "--all"}, 0, openRun(), ExitUsage, ""},
		{[]string{"upgrade", "--job", "now"}, 0, openRun(), ExitUsage, ""},
	} {
		e, stderr := upgradeTestEnv(t, c.euid)
		var out strings.Builder
		e.Stdout = &out
		e.Upgrade.View = openRunView(t, c.st, hostops.UpgradeUnitState{Active: "inactive"})
		if got := Run(context.Background(), c.args, e); got != c.want || !strings.Contains(out.String(), c.out) {
			t.Errorf("%v: exit %d, out %q, err %q", c.args, got, out.String(), stderr.String())
		}
	}
	e, _ := upgradeTestEnv(t, 1000)
	var out strings.Builder
	e.Stdout = &out
	e.Upgrade.View = openRunView(t, openRun(), hostops.UpgradeUnitState{Active: "inactive"})
	if got := Run(context.Background(), []string{"upgrade", "--status"}, e); got == ExitOK || got == hostops.UpgradeRunOpen || out.Len() != 0 {
		t.Errorf("not root: exit %d, %q", got, out.String())
	}
}

// A run that works or waits for its next try holds the timers' backups back; one that a person stopped does not.
// Mutation: asking the state file alone, which would stop the backups for as long as a paused run stays open.
func TestUpgradeUnderway(t *testing.T) {
	ended := openRun()
	ended.Ended, ended.State = true, "ok"
	nodes := openRun()
	nodes.NodesOnly = true
	for _, c := range []struct {
		name string
		st   *hostops.UpgradeState
		unit string
		want bool
	}{
		{"no run", nil, "inactive", false},
		{"working", openRun(), "active", true},
		{"between tries", openRun(), "activating", true},
		{"paused by a person", openRun(), "inactive", false},
		{"given up by systemd", openRun(), "failed", false},
		{"ended", ended, "active", false},
		// Mutation: skip the backups beside a run that makes none and stops nothing.
		{"the nodes alone", nodes, "active", false},
	} {
		e, _ := upgradeTestEnv(t, 0)
		e.Upgrade.View = openRunView(t, c.st, hostops.UpgradeUnitState{Active: c.unit})
		if got := upgradeUnderway(context.Background(), e); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
