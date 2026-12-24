package dbtest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// hubSide is the hub's feed, view and rollout over the real store as ctrlz_hub, wired as internal/hub wires them.
type hubSide struct {
	feed *hubctl.Feed
	view *hubview.View
	roll *hubroll.Roll
}

func (w *world) hubSide(st *store.Store) *hubSide {
	h := &hubSide{view: hubview.New(), roll: hubroll.New(hubroll.Config{})}
	h.feed = &hubctl.Feed{St: st, Roll: h.roll, Wanted: st.HubLogRestartWanted,
		Reload: func(ctx context.Context) error { return h.view.Load(ctx, st, w.arts) },
		Before: func(ctx context.Context, head store.HubLogHead, _ bool) error {
			_, err := h.view.Catch(ctx, st, head.Seq)
			return err
		},
	}
	return h
}

// follows checks that a hub is at the head of the log and judges both tenants' Endpoints by it.
func (w *world) follows(t *testing.T, name string, h *hubSide) {
	t.Helper()
	head := uint64(w.count(t, `SELECT coalesce(max(seq), 0) FROM ctrlz.config_log`))
	if h.feed.State() != hubctl.LogFollowing || !h.feed.Begun() || h.view.Seq() != head || h.roll.Latest() != head {
		t.Fatalf("%s: state %v, view %d, roll %d, head %d", name, h.feed.State(), h.view.Seq(), h.roll.Latest(), head)
	}
	if h.view.Skipped() != 0 {
		t.Fatalf("%s: %d entries the view could not decode", name, h.view.Skipped())
	}
	node := uuid.MustParse(seededNodes[0])
	for _, e := range []uuid.UUID{w.A.Endpoint, w.B.Endpoint} {
		if !h.view.Allowed(e, node, time.Now()) {
			t.Fatalf("%s: a node of the pair may not report for Endpoint %s", name, e)
		}
	}
}

// TestTheHubFollowsARestartedLogWithoutBeingRestarted: the compiler's real restart (9.8) on the real tables, read by the hub's real
// statements. A hub that ran through the restore and one that started on the emptied log both end at the head of the new log
// without being restarted, and follow the entries after it.
func TestTheHubFollowsARestartedLogWithoutBeingRestarted(t *testing.T) {
	w := newWorld(t)
	// A valid table of the two seeded nodes (public addresses and a key each), so the log carries a membership.
	for i, id := range seededNodes {
		if err := w.db.Exec(w.ctx, `UPDATE ctrlz.nodes SET dns_advertised_ip = $2::inet, proxy_advertised_ip = $3::inet, spki_sha256 = sha256(convert_to($4::text, 'UTF8')) WHERE id = $1::uuid`,
			id, fmt.Sprintf("93.184.216.%d", i+1), fmt.Sprintf("93.184.216.%d", i+101), "seed-key-"+id); err != nil {
			t.Fatal(err)
		}
	}
	w.run(t, w.compiler(t, "w1"))
	st := w.db.Store(w.ctx, t, store.RoleHub)

	running := w.hubSide(st)
	if err := running.feed.Start(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.follows(t, "before the restore", running)
	if _, recent := running.view.Restarted(w.clk.t); recent {
		t.Fatal("a panel's first log is taken for a restored one")
	}
	oldHead := running.view.Seq()

	w.restore(t, oldHead+1000)
	running.feed.PollLog(w.ctx)
	running.feed.PollHead(w.ctx)
	if running.feed.State() != hubctl.LogWaiting || running.view.Seq() != oldHead || running.roll.Latest() != oldHead {
		// Mutation: the emptied log empties the view, or counts as a log that went back.
		t.Fatalf("on the emptied log: state %v, view %d, roll %d", running.feed.State(), running.view.Seq(), running.roll.Latest())
	}
	started := w.hubSide(st)
	if err := started.feed.Start(w.ctx); err != nil {
		t.Fatal(err)
	}
	if started.feed.State() != hubctl.LogWaiting || started.feed.Begun() {
		t.Fatalf("a hub started on the emptied log: state %v", started.feed.State())
	}

	c := w.compiler(t, "w2")
	w.clk.t = w.clk.t.Add(time.Second)
	if err := c.Tick(w.ctx); err != nil {
		t.Fatalf("the restart: %v", err)
	}
	for name, h := range map[string]*hubSide{"the hub that ran through": running, "the hub that started on the empty log": started} {
		h.feed.PollLog(w.ctx)
		w.follows(t, name, h)
		if h.view.Seq() <= oldHead+1000 {
			t.Fatalf("%s: head %d is not above the floor", name, h.view.Seq())
		}
	}
	// What the ingest asks after a restore (p5-analytics 5.4), of the entries the compiler really writes: also of a hub that starts
	// now and loads the restart's own snapshot, so that it never applies the first entry.
	late := w.hubSide(st)
	if err := late.feed.Start(w.ctx); err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]*hubSide{"ran through": running, "started on the empty log": started, "started after": late} {
		if at, recent := h.view.Restarted(w.clk.t); !recent || w.clk.t.Sub(at) > time.Minute {
			t.Fatalf("%s: restarted at %v (recent %v), the compiler wrote at %v", name, at, recent, w.clk.t)
		}
		if _, _, found := h.view.Membership(); !found {
			t.Fatalf("%s: no membership, so the uploads would wait for ever", name)
		}
	}
	first := running.view.Seq()

	// An ordinary entry follows on the new chain.
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, 'after.example.test', 'domain', 'block')`, w.A.Tenant, w.A.Profile); err != nil {
		t.Fatal(err)
	}
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'profile', $2, gen_random_uuid())`, w.A.Tenant, w.A.Profile); err != nil {
		t.Fatal(err)
	}
	w.run(t, c)
	for name, h := range map[string]*hubSide{"the hub that ran through": running, "the hub that started on the empty log": started} {
		h.feed.PollLog(w.ctx)
		w.follows(t, name+", one entry later", h)
		if h.view.Seq() <= first {
			t.Fatalf("%s: the entry after the restart was not read", name)
		}
	}
}
