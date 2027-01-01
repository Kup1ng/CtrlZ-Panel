package hubctl

import (
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
)

// T-345: the zones a node is told to serve across the transition window of a domain change. ConfigBuilder takes its clock as a
// field, so the test steps it across transition_until and reads NodeConfig.Zones at each step.

// The old zone sorts before the new one, so a builder that listed the new zone first (the order the two are found in) would
// be caught by the pinned order.
const (
	zoneWindowOld = "dns.example.ir"
	zoneWindowNew = "dns.zulu.ir"
)

func TestNodeConfigZonesAcrossTheTransitionWindow(t *testing.T) {
	until := time.Unix(1_800_000_000, 0)
	now := until.Add(-24 * time.Hour)
	b := &ConfigBuilder{Now: func() time.Time { return now }}
	read := configRead("hybrid")
	read.DNSZone, read.PrevZone, read.PrevUntil = zoneWindowNew, zoneWindowOld, until

	for _, c := range []struct {
		name string
		at   time.Time
		want []string
	}{
		{"a day before the end", until.Add(-24 * time.Hour), []string{zoneWindowOld, zoneWindowNew}},
		{"a second before the end", until.Add(-time.Second), []string{zoneWindowOld, zoneWindowNew}},
		{"a nanosecond before the end", until.Add(-time.Nanosecond), []string{zoneWindowOld, zoneWindowNew}},
		{"at the end", until, []string{zoneWindowNew}},
		{"a nanosecond after the end", until.Add(time.Nanosecond), []string{zoneWindowNew}},
		{"a day after the end", until.Add(24 * time.Hour), []string{zoneWindowNew}},
	} {
		now = c.at
		if got := b.Zones(read); !slices.Equal(got, c.want) {
			t.Errorf("%s: Zones %v, want %v", c.name, got, c.want)
		}
		// The message the node receives carries the same list, in the same order: the node's validator accepts it.
		cfg, err := b.Build(read)
		if err != nil {
			t.Fatalf("%s: Build: %v", c.name, err)
		}
		if !slices.Equal(cfg.Zones, c.want) {
			t.Errorf("%s: NodeConfig.Zones %v, want %v", c.name, cfg.Zones, c.want)
		}
	}

	// Time passing is enough: the same row, read again after the end, no longer holds the old zone, with no write to the row.
	now = until.Add(-time.Minute)
	before := b.Zones(read)
	now = until.Add(time.Minute)
	after := b.Zones(read)
	if len(before) != 2 || len(after) != 1 || after[0] != zoneWindowNew {
		t.Fatalf("before %v, after %v", before, after)
	}

	// No window (a first set, or an end already passed and cleared): the one zone, and with no zone at all the placeholder.
	one := configRead("hybrid")
	one.DNSZone = zoneWindowNew
	if got := b.Zones(one); !slices.Equal(got, []string{zoneWindowNew}) {
		t.Fatalf("no transition: %v", got)
	}
	// No zone at all (a panel not yet given its domain): the placeholder, so the node still has a zone to serve.
	none := configRead("hybrid")
	none.DNSZone = ""
	if got := b.Zones(none); !slices.Equal(got, []string{hubtrust.PlaceholderZone}) {
		t.Fatalf("no zone: %v", got)
	}
	// A previous zone equal to the current one is listed once.
	same := one
	same.PrevZone, same.PrevUntil = zoneWindowNew, until.Add(time.Hour)
	now = until
	if got := b.Zones(same); !slices.Equal(got, []string{zoneWindowNew}) {
		t.Fatalf("the same zone twice: %v", got)
	}
}
