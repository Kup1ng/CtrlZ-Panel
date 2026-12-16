package xraycore

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each row fails if the order of Of's checks changes: a stale or silent node must stay Unknown even with an old version or an open alert,
// a node with no release must not be Stopped by an alert, and Stopped carries the alert's time while the other states carry none.
func TestOf(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) *time.Time { v := now.Add(-ago); return &v }
	opened := at(20 * time.Minute)
	for _, c := range []struct {
		name      string
		heartbeat *time.Time
		installed string
		down      *time.Time
		want      State
		wantSince bool
	}{
		{"never reported", nil, "v26.11.9", nil, Unknown, false},
		{"never reported, with an alert", nil, "v26.11.9", opened, Unknown, false},
		{"stale by a second over the limit", at(StaleAfter), "v26.11.9", nil, Unknown, false},
		{"stale with an open alert", at(time.Hour), "v26.11.9", opened, Unknown, false},
		{"stale and no release", at(time.Hour), "", nil, Unknown, false},
		{"just under the limit is recent", at(StaleAfter - time.Second), "v26.11.9", nil, Running, false},
		{"recent, no release", at(time.Second), "", nil, NotInstalled, false},
		{"recent, no release, an alert", at(time.Second), "", opened, NotInstalled, false},
		{"recent, release, no alert", at(time.Second), "v26.11.9", nil, Running, false},
		{"recent, release, open alert", at(time.Second), "v26.11.9", opened, Stopped, true},
		{"heartbeat in the future (a wrong clock) is recent", at(-time.Hour), "v26.11.9", nil, Running, false},
	} {
		got, since := Of(now, c.heartbeat, c.installed, c.down)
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
