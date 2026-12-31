package xraycore

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each row fails if the order of Of's checks changes: a stale or silent node must stay Unknown even with an old version or a fault,
// a node with no release must not be Stopped and carries no reason, a fault (not an alert row) makes a node Stopped with its own reason,
// two faults at once give Crashed, and the time is that reason's own alert (the crash alert for Crashed, the guard alert for GuardOff).
func TestOf(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) *time.Time { v := now.Add(-ago); return &v }
	crashAt, guardAt := at(20*time.Minute), at(5*time.Minute)
	type facts = Facts
	for _, c := range []struct {
		name       string
		f          facts
		want       State
		wantReason Reason
		wantSince  *time.Time
	}{
		{"never reported", facts{Installed: "v26.11.9"}, Unknown, "", nil},
		{"never reported, with both faults and alerts", facts{Installed: "v26.11.9", XrayDown: true, DownSince: crashAt, NFTFailed: true, GuardSince: guardAt}, Unknown, "", nil},
		{"stale by a second over the limit", facts{LastHeartbeat: at(StaleAfter), Installed: "v26.11.9"}, Unknown, "", nil},
		{"stale with a crash fault and an open alert", facts{LastHeartbeat: at(time.Hour), Installed: "v26.11.9", XrayDown: true, DownSince: crashAt}, Unknown, "", nil},
		{"stale with a guard fault and an open alert", facts{LastHeartbeat: at(time.Hour), Installed: "v26.11.9", NFTFailed: true, GuardSince: guardAt}, Unknown, "", nil},
		{"stale and no release", facts{LastHeartbeat: at(time.Hour)}, Unknown, "", nil},
		{"just under the limit is recent", facts{LastHeartbeat: at(StaleAfter - time.Second), Installed: "v26.11.9"}, Running, "", nil},
		{"recent, no release", facts{LastHeartbeat: at(time.Second)}, NotInstalled, "", nil},
		{"recent, no release, a crash fault and an alert", facts{LastHeartbeat: at(time.Second), XrayDown: true, DownSince: crashAt}, NotInstalled, "", nil},
		{"recent, no release, a guard fault and an alert", facts{LastHeartbeat: at(time.Second), NFTFailed: true, GuardSince: guardAt}, NotInstalled, "", nil},
		{"recent, release, no fault, no alert", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9"}, Running, "", nil},
		{"crash fault, open alert", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", XrayDown: true, DownSince: crashAt}, Stopped, Crashed, crashAt},
		// The alert was acknowledged (closed) or is not raised yet while the fault holds: still stopped, with no time to give.
		{"crash fault, no open alert", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", XrayDown: true}, Stopped, Crashed, nil},
		{"guard fault, open alert", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", NFTFailed: true, GuardSince: guardAt}, Stopped, GuardOff, guardAt},
		{"guard fault, no open alert", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", NFTFailed: true}, Stopped, GuardOff, nil},
		// Two reasons at once: the crash wins, with the crash alert's time, never the guard's.
		{"both faults, both alerts", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", XrayDown: true, DownSince: crashAt, NFTFailed: true, GuardSince: guardAt}, Stopped, Crashed, crashAt},
		{"both faults, only the guard alert open", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", XrayDown: true, NFTFailed: true, GuardSince: guardAt}, Stopped, Crashed, nil},
		// An alert row alone is no fault: the hub closes it when the fault ends, and a late close must not keep the page on stopped.
		{"open crash alert, no fault", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", DownSince: crashAt}, Running, "", nil},
		{"open guard alert, no fault", facts{LastHeartbeat: at(time.Second), Installed: "v26.11.9", GuardSince: guardAt}, Running, "", nil},
		{"heartbeat in the future (a wrong clock) is recent", facts{LastHeartbeat: at(-time.Hour), Installed: "v26.11.9"}, Running, "", nil},
	} {
		got, reason, since := Of(now, c.f)
		if got != c.want {
			t.Errorf("%s: state %q, want %q", c.name, got, c.want)
		}
		if reason != c.wantReason {
			t.Errorf("%s: reason %q, want %q", c.name, reason, c.wantReason)
		}
		if (since == nil) != (c.wantSince == nil) || (since != nil && !since.Equal(*c.wantSince)) {
			t.Errorf("%s: since %v, want %v", c.name, since, c.wantSince)
		}
	}
}

// The Nodes page and this package must call a node out of touch at the same age. Fails when either number moves alone.
func TestStaleAfterEqualsTheNodesPageRule(t *testing.T) {
	src, err := os.ReadFile("../../../packages/api-client/src/admin/hooks/nodes.ts")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`STALE_AFTER_MS\s*=\s*([0-9_]+)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("STALE_AFTER_MS not found in nodes.ts: the Nodes page rule moved, so find it again")
	}
	ms, err := strconv.Atoi(strings.ReplaceAll(string(m[1]), "_", ""))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(ms)*time.Millisecond != StaleAfter {
		t.Fatalf("nodes.ts says %d ms, StaleAfter is %v", ms, StaleAfter)
	}
}
