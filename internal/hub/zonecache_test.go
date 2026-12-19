package hub

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubrole"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type zoneStore struct {
	ControlStore // only HubLiveZones is called
	zones        store.HubZones
	err          error
	reads        int
}

func (z *zoneStore) HubLiveZones(context.Context) (store.HubZones, error) {
	z.reads++
	return z.zones, z.err
}

// H-r1-5 and H-r1-10: a read that fails is not "no zone". Until one read has succeeded the answer is unknown, which the hub
// reads as probing (so Ready waits for probe rounds that cannot complete), and a failed read is not tried again by every caller.
func TestZoneCacheTellsUnknownFromNoneAndDoesNotReadOnEveryCall(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	zs := &zoneStore{err: errors.New("down")}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	for i := 0; i < 5; i++ {
		if zone, known := c.get(d); zone != "" || known {
			t.Fatalf("a failed read answers (%q, %v), want unknown", zone, known)
		}
	}
	if zs.reads != 1 {
		t.Fatalf("a failed read was repeated by every caller: %d reads", zs.reads)
	}
	now = now.Add(zoneRetry)
	zs.err, zs.zones = nil, store.HubZones{DNSZone: "dns.example.ir"}
	if zone, known := c.get(d); zone != "dns.example.ir" || !known || zs.reads != 2 {
		t.Fatalf("after the retry window: (%q, %v) after %d reads", zone, known, zs.reads)
	}
	// A later failure keeps the last answer, and the window is the short one.
	now = now.Add(zoneEvery)
	zs.err = errors.New("down")
	for i := 0; i < 3; i++ {
		if zone, known := c.get(d); zone != "dns.example.ir" || !known {
			t.Fatalf("the last answer stands: (%q, %v)", zone, known)
		}
	}
	if zs.reads != 3 {
		t.Fatalf("reads %d, want 3", zs.reads)
	}
}

// The ACME relay asks for every live zone each second. A zone that is moving has two, the old one kept until transition_until.
// The old zone sorts first here, because the list is sorted and not ordered by age. The asking does not become a read each time:
// the 30 s window of get stands.
func TestZoneCacheLiveListsBothZonesOfATransitionWithoutReadingEachCall(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: now.Add(time.Hour)}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	for i := 0; i < 5; i++ {
		got := c.live(d)
		if len(got) != 2 || got[0] != "dns.example.ir" || got[1] != "dns.zulu.ir" {
			t.Fatalf("live %v", got)
		}
	}
	if zs.reads != 1 {
		t.Fatalf("reads %d, want 1", zs.reads)
	}
	// After the transition only the new zone is live.
	now = now.Add(2 * time.Hour)
	if got := c.live(d); len(got) != 1 || got[0] != "dns.zulu.ir" {
		t.Fatalf("after the transition: %v", got)
	}
}

// T-345 (D1): the zone the prober and the role check go through is the previous zone while the window has more than ProbeLead left and the
// new zone after, whichever of the two names sorts first. The old code took the first of the sorted live list, so with the old zone sorting first it
// answered the old zone through the whole window and, with the new zone sorting first, the new one from the first second.
func TestZoneCacheProbeZoneDoesNotFollowSortOrder(t *testing.T) {
	for _, c := range []struct{ name, newZone, oldZone string }{
		{"old sorts first", "dns.zulu.ir", "dns.example.ir"},
		{"new sorts first", "dns.example.ir", "dns.zulu.ir"},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := time.Unix(1_000_000, 0)
			until := now.Add(time.Hour)
			zs := &zoneStore{zones: store.HubZones{DNSZone: c.newZone, PrevDNSZone: c.oldZone, TransitionUntil: until}}
			d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
			var cache zoneCache
			if zone, known := cache.get(d); zone != c.oldZone || !known {
				t.Fatalf("at the start of the window the probe zone is (%q, %v), want the previous zone %q", zone, known, c.oldZone)
			}
			now = until.Add(-hubtrust.ProbeLead)
			if zone, _ := cache.get(d); zone != c.newZone {
				t.Fatalf("at the lead the probe zone is %q, want the new zone %q", zone, c.newZone)
			}
			now = until
			if zone, _ := cache.get(d); zone != c.newZone {
				t.Fatalf("at transition_until the probe zone is %q, want %q", zone, c.newZone)
			}
		})
	}
}

// T-345 (D1): the cache reads again at the two instants where the answers move by themselves, so the probe zone changes at
// transition_until minus ProbeLead and the old zone leaves the live list at transition_until, never up to 30 s late. Between those the
// 30 s window still stands.
func TestZoneCacheReadsAgainAtTheSwitchAndAtTransitionUntil(t *testing.T) {
	until := time.Unix(1_000_000, 0)
	now := until.Add(-75 * time.Second)
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	at := func(offset time.Duration, wantReads int, wantProbe string, wantLive int) {
		t.Helper()
		now = until.Add(offset)
		zone, _ := c.get(d)
		live := c.live(d)
		if zone != wantProbe || len(live) != wantLive || zs.reads != wantReads {
			t.Fatalf("at T%+v: probe %q, live %v, %d reads; want probe %q, %d live, %d reads", offset, zone, live, zs.reads, wantProbe, wantLive, wantReads)
		}
	}
	at(-75*time.Second, 1, "dns.example.ir", 2)
	// The 30 s window would run to T-45, but the switch is at T-60: nothing is read before it, and it is read at it.
	at(-61*time.Second, 1, "dns.example.ir", 2)
	at(-60*time.Second, 2, "dns.zulu.ir", 2)
	// The window from T-60 would end at T-30, where the ordinary 30 s read falls; then the next one is T itself.
	at(-31*time.Second, 2, "dns.zulu.ir", 2)
	at(-30*time.Second, 3, "dns.zulu.ir", 2)
	at(-time.Nanosecond, 3, "dns.zulu.ir", 2)
	// At transition_until the old zone is no longer live, in the same call.
	at(0, 4, "dns.zulu.ir", 1)
	// Nothing is left to wait for: the ordinary window runs.
	at(29*time.Second, 4, "dns.zulu.ir", 1)
	at(30*time.Second, 5, "dns.zulu.ir", 1)
}

// T-345 (D1): the role check of SC 5.2b asks role.verify.<zone> of the probe zone, through the hub's own wiring. During a window whose old
// zone sorts first that is the previous zone, and the new zone from the lead on. The recorder stands in for the prober; the zone cache, the
// settings and the Config the hub builds are the real ones.
func TestRoleCheckUsesTheProbeZone(t *testing.T) {
	until := time.Unix(1_000_000, 0)
	now := until.Add(-10 * time.Minute)
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	h := &Hub{}
	cfg := h.roleConfig(d)
	rec := &zoneRecorder{}
	cfg.Probe = rec
	cfg.Store = oneNodeRoles{}
	check := hubrole.New(cfg)

	check.Round(context.Background())
	if got := rec.take(); len(got) == 0 || got[0] != "dns.example.ir" {
		t.Fatalf("early in the window the role check asked %v, want the previous zone dns.example.ir", got)
	}
	now = until.Add(-hubtrust.ProbeLead)
	check.Round(context.Background())
	got := rec.take()
	if len(got) == 0 {
		t.Fatal("no role probe after the lead")
	}
	for _, z := range got {
		if z != "dns.zulu.ir" {
			t.Fatalf("after the lead the role check asked %v, want the new zone dns.zulu.ir", got)
		}
	}
}

type zoneRecorder struct {
	mu    sync.Mutex
	zones []string
}

func (r *zoneRecorder) Role(_ context.Context, _ netip.Addr, zone, _ string, _ netip.Addr) hubprobe.Verdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zones = append(r.zones, zone)
	return hubprobe.Match
}

func (r *zoneRecorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.zones
	r.zones = nil
	return out
}

type oneNodeRoles struct{}

func (oneNodeRoles) HubRoleNodes(context.Context) ([]store.HubRoleNode, error) {
	return []store.HubRoleNode{{ID: uuid.New(), DNSAdv: netip.MustParseAddr("192.0.2.1"), Held: true}}, nil
}
func (oneNodeRoles) HubRoleNodeByID(context.Context, uuid.UUID) (store.HubRoleNode, bool, error) {
	return store.HubRoleNode{}, false, nil
}
func (oneNodeRoles) HubRoleSet(context.Context, store.HubRoleNode, bool) (bool, error) {
	return true, nil
}

// T-345 (D1, review F2): the prober's SNI is read through the hub's own proberConfig, not through the cache alone. A prober wired to the
// first sorted live zone, or to the live list, would keep every cache test green and still probe the retired zone from the start of the
// window and a zone the CA no longer covers at its end.
func TestProberConfigUsesTheProbeZone(t *testing.T) {
	until := time.Unix(1_000_000, 0)
	now := until.Add(-10 * time.Minute)
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	h := &Hub{trackers: hubctl.NewTrackers(d.Now)}
	cfg := h.proberConfig(d, func(string, store.HubAlertKind, map[string]string, func()) bool { return true },
		func(store.HubAlertKind, string, func()) bool { return true })
	probing := h.probing(d)

	if got := cfg.Zone(); got != "dns.example.ir" {
		t.Fatalf("early in the window the prober's SNI zone is %q, want the previous zone dns.example.ir", got)
	}
	if !probing() {
		t.Fatal("the failover loop is not probing early in the window")
	}
	now = until.Add(-hubtrust.ProbeLead)
	if got := cfg.Zone(); got != "dns.zulu.ir" {
		t.Fatalf("from the lead the prober's SNI zone is %q, want the new zone dns.zulu.ir", got)
	}
	if !probing() {
		t.Fatal("the failover loop is not probing after the lead")
	}
}

// T-345 (D1, review F6): the cache keeps an absolute instant for its next read, so a clock stepped back is a clock the cache waits out
// with no new read. The answers are computed from the one row it holds at the clock it is asked at (T345F-SEC-r2-1), so after the step
// back the pair (probe zone, live list) is the pair of that earlier moment, and both come from the same row.
func TestZoneCacheAnswersOneReadWhenTheClockStepsBack(t *testing.T) {
	until := time.Unix(1_000_000, 0)
	now := until.Add(-30 * time.Second)
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	if zone, _ := c.get(d); zone != "dns.zulu.ir" {
		t.Fatalf("after the lead the probe zone is %q", zone)
	}
	now = until.Add(-5 * time.Minute) // stepped back by more than the 30 s window
	zone, known := c.get(d)
	live := c.live(d)
	if !known || zone != "dns.example.ir" || len(live) != 2 {
		t.Fatalf("after the step back: (%q, %v), live %v; want the previous zone of that moment and both zones live", zone, known, live)
	}
	// The step back is one new read (T345F-SEC-r3-1), not a wait of up to the step plus 30 s: a settings change is seen at once.
	if zs.reads != 2 {
		t.Fatalf("%d reads after the step back, want 2 (the step back reads once)", zs.reads)
	}
	zs.zones.DNSZone = "dns.new.ir"
	c.get(d)
	if zs.reads != 2 {
		t.Fatalf("%d reads, a second call at the same stepped-back clock must wait out the new deadline", zs.reads)
	}
	now = now.Add(-2 * zoneSlack) // a second step back reads again, and the changed row is seen
	c.get(d)
	if zs.reads != 3 {
		t.Fatalf("%d reads after the second step back, want 3", zs.reads)
	}
	if row := c.row.Load(); row == nil || row.DNSZone != "dns.new.ir" {
		t.Fatalf("the changed row was not seen after a step back: %+v", row)
	}
}

// T345F-SEC-r2-1: the switches at T-ProbeLead and at T happen on the clock, not on a successful read. The last good read is at T-75 s and
// every read after it fails (a control pool under pressure, while EnsureZone and the config pass still get their rows): the probe zone must
// be the new zone at T-60 s and the live list must hold only the new zone at T. Answers stored at read time would stay on the retired zone and
// every node probe would ask for a zone the nodes no longer hold.
func TestZoneCacheSwitchesOnTheClockWhileReadsFail(t *testing.T) {
	until := time.Unix(1_000_000, 0)
	now := until.Add(-75 * time.Second)
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.zulu.ir", PrevDNSZone: "dns.example.ir", TransitionUntil: until}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	if zone, known := c.get(d); zone != "dns.example.ir" || !known {
		t.Fatalf("at T-75 s: (%q, %v), want the previous zone", zone, known)
	}
	zs.err = errors.New("control pool timed out")
	for _, step := range []struct {
		at        time.Duration
		wantProbe string
		wantLive  int
	}{
		{-61 * time.Second, "dns.example.ir", 2},
		{-60 * time.Second, "dns.zulu.ir", 2},
		{-time.Nanosecond, "dns.zulu.ir", 2},
		{0, "dns.zulu.ir", 1},
		{time.Minute, "dns.zulu.ir", 1},
	} {
		now = until.Add(step.at)
		zone, known := c.get(d)
		live := c.live(d)
		if !known || zone != step.wantProbe || len(live) != step.wantLive || (step.wantLive == 1 && live[0] != "dns.zulu.ir") {
			t.Fatalf("at T%+v with failing reads: (%q, %v), live %v; want probe %q and %d live", step.at, zone, known, live, step.wantProbe, step.wantLive)
		}
	}
}

// T345F-SEC-R5-2: the mark of the highest clock is raised by every call, not only by a read. A read at t0 sets the next read to t0+30 s. A
// cached call at t0+25 s raises the mark. The clock then steps back 20 s, to t0+5 s: that is before the mark, though it is after the last
// read, so the cache reads at once and a settings change is seen. With the mark kept only at reads, the step (t0+5 s is after t0) was
// not noticed and the change stayed hidden until the clock reached t0+30 s.
func TestZoneCacheSeesAStepBackThatDoesNotCrossTheLastRead(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.old.ir"}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	c.get(d)
	now = t0.Add(25 * time.Second)
	c.get(d) // cached; raises the mark
	if zs.reads != 1 {
		t.Fatalf("%d reads, the window stands", zs.reads)
	}
	zs.zones.DNSZone = "dns.new.ir"
	now = t0.Add(5 * time.Second) // 20 s back: after the last read, before the mark
	if zone, _ := c.get(d); zone != "dns.new.ir" || zs.reads != 2 {
		t.Fatalf("after a step back that does not cross the last read: zone %q, %d reads; want the changed row and 2 reads", zone, zs.reads)
	}
}

// T345F-SEC-R5-2: calls that read the clock a moment apart and arrive out of order (the prober, the role check and live() at the same
// time) are not a step back. A call 500 ms behind the highest clock is answered from the cache.
func TestZoneCacheIgnoresReorderingWithinTheSlack(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0
	zs := &zoneStore{zones: store.HubZones{DNSZone: "dns.old.ir"}}
	d := Deps{Stores: Stores{Control: zs}, Now: func() time.Time { return now }}
	var c zoneCache
	c.get(d)
	now = t0.Add(10 * time.Second)
	c.get(d)
	now = t0.Add(10*time.Second - 500*time.Millisecond)
	c.get(d)
	c.get(d)
	if zs.reads != 1 {
		t.Fatalf("%d reads: a call 500 ms behind the mark read again", zs.reads)
	}
}
