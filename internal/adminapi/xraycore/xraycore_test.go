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
// a node with no release must not be Stopped, the fault (not the alert row) makes a node Stopped, and Stopped carries the open alert's
// time when there is one while the other states carry none.
func TestOf(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) *time.Time { v := now.Add(-ago); return &v }
	opened := at(20 * time.Minute)
	for _, c := range []struct {
		name      string
		heartbeat *time.Time
		installed string
		fault     bool
		down      *time.Time
		want      State
		wantSince bool
	}{
		{"never reported", nil, "v26.11.9", false, nil, Unknown, false},
		{"never reported, with a fault and an alert", nil, "v26.11.9", true, opened, Unknown, false},
		{"stale by a second over the limit", at(StaleAfter), "v26.11.9", false, nil, Unknown, false},
		{"stale with a fault and an open alert", at(time.Hour), "v26.11.9", true, opened, Unknown, false},
		{"stale and no release", at(time.Hour), "", false, nil, Unknown, false},
		{"just under the limit is recent", at(StaleAfter - time.Second), "v26.11.9", false, nil, Running, false},
		{"recent, no release", at(time.Second), "", false, nil, NotInstalled, false},
		{"recent, no release, a fault and an alert", at(time.Second), "", true, opened, NotInstalled, false},
		{"recent, release, no fault, no alert", at(time.Second), "v26.11.9", false, nil, Running, false},
		{"recent, release, fault, open alert", at(time.Second), "v26.11.9", true, opened, Stopped, true},
		// The alert was acknowledged (closed) or is not raised yet while the fault holds: still stopped, with no time to give.
		{"recent, release, fault, no open alert", at(time.Second), "v26.11.9", true, nil, Stopped, false},
		// An alert row alone is no fault: the hub closes it when the fault ends, and a late close must not keep the page on stopped.
		{"recent, release, open alert, no fault", at(time.Second), "v26.11.9", false, opened, Running, false},
		{"heartbeat in the future (a wrong clock) is recent", at(-time.Hour), "v26.11.9", false, nil, Running, false},
	} {
		got, since := Of(now, c.heartbeat, c.installed, c.fault, c.down)
		if got != c.want {
			t.Errorf("%s: state %q, want %q", c.name, got, c.want)
		}
		if (since != nil) != c.wantSince {
			t.Errorf("%s: since %v, want set=%v", c.name, since, c.wantSince)
		}
		if since != nil && !since.Equal(*opened) {
			t.Errorf("%s: since %v is not the alert's opening %v", c.name, since, opened)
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
