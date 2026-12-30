package adminapi

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// T404-loc-3: the Locations page says nothing about the health of a location on a node until the node has judged an enabled config of
// it. Mutation caught: healthy set from the count of enabled configs (a node that never reported reads as unhealthy), or from the
// report of a config that is switched off.
func TestLocationHealthIsAbsentUntilAConfigIsReported(t *testing.T) {
	node, loc := uuid.New(), uuid.New()
	at, yes, no := time.Unix(1_700_000_000, 0), true, false
	fact := func(enabled bool, healthy *bool) store.LocationConfigFact {
		f := store.LocationConfigFact{Node: node, Location: loc, Enabled: enabled, Healthy: healthy}
		if healthy != nil {
			f.ReportedAt = &at
		}
		return f
	}
	for _, c := range []struct {
		name  string
		facts []store.LocationConfigFact
		want  *bool
	}{
		{"never reported", []store.LocationConfigFact{fact(true, nil), fact(true, nil)}, nil},
		{"only a disabled config reported", []store.LocationConfigFact{fact(true, nil), fact(false, &yes)}, nil},
		{"a report with no health", []store.LocationConfigFact{{Node: node, Location: loc, Enabled: true, State: "applied", ReportedAt: &at}}, nil},
		{"reported bad", []store.LocationConfigFact{fact(true, &no), fact(true, nil)}, &no},
		{"one of them good", []store.LocationConfigFact{fact(true, &no), fact(true, &yes)}, &yes},
	} {
		rows := locationRows([]store.AdminLocation{{ID: loc}}, []store.NodeRow{{ID: node, Status: "active"}}, c.facts, nil, nil, nil, nil)
		if len(rows) != 1 || len(rows[0].Nodes) != 1 {
			t.Fatalf("%s: rows %+v", c.name, rows)
		}
		got := rows[0].Nodes[0].Healthy
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("%s: healthy %v, want %v", c.name, healthText(got), healthText(c.want))
		}
	}
}

func healthText(b *bool) string {
	switch {
	case b == nil:
		return "absent"
	case *b:
		return "true"
	}
	return "false"
}
