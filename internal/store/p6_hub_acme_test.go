package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The hub's side of the ACME relay (p6-ops 5.3 steps 3 to 5) through the hub's own wrappers and login: the newest open challenges of exactly the
// names it asks for, the acks it records and the two marks it sets. Container test: it runs on GitHub (D69).
func TestP6HubAcmeRelayWrappers(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	op := uuid.MustParse(p6Operator)
	names := []string{"dns.example.test", "*.dns.example.test"}
	var order uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		order, err = g.AcmeOrderQueue("wildcard", "issue", names, op)
		return err
	})
	node := uuid.MustParse("00000000-0000-7000-8000-0000000000c2")
	if err := db.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, 1, 'n1', 'active', '192.0.2.1')`, node); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	fq := "_acme-challenge.dns.example.test"
	var old, newest, other uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		if old, err = g.AcmeChallengeInsert(order, fq, strings.Repeat("A", 43), now.Add(30*time.Minute)); err != nil {
			return err
		}
		if newest, err = g.AcmeChallengeInsert(order, fq, strings.Repeat("B", 43), now.Add(30*time.Minute)); err != nil {
			return err
		}
		other, err = g.AcmeChallengeInsert(order, "_acme-challenge.other.example.test", strings.Repeat("C", 43), now.Add(30*time.Minute))
		return err
	})

	// The newest first, by exact name, none of another zone, and the limit holds.
	rows, err := hub.HubAcmeChallenges(ctx, now, []string{fq}, 16)
	if err != nil || len(rows) != 2 || rows[0].ID != newest || rows[1].ID != old || rows[0].Value != strings.Repeat("B", 43) {
		t.Fatalf("the hub reads %d rows (%v): %v", len(rows), rows, err)
	}
	for _, r := range rows {
		if r.ID == other {
			t.Fatal("a challenge of another name reached the hub")
		}
	}
	if rows, err = hub.HubAcmeChallenges(ctx, now, []string{fq}, 1); err != nil || len(rows) != 1 || rows[0].ID != newest {
		t.Fatalf("the limit: %d rows, %v", len(rows), err)
	}
	if rows, err = hub.HubAcmeChallenges(ctx, now.Add(time.Hour), []string{fq}, 16); err != nil || len(rows) != 0 {
		t.Fatalf("expired challenges: %d rows, %v", len(rows), err)
	}

	if err := hub.HubAcmeNeeded(ctx, newest, []uuid.UUID{node}); err != nil {
		t.Fatal(err)
	}
	if err := hub.HubAcmeAckRecord(ctx, newest, node, now); err != nil {
		t.Fatal(err)
	}
	// A challenge the worker deleted between the read and the ack is an error the caller reads as "nothing to record", not a panic or a row.
	if err := hub.HubAcmeAckRecord(ctx, uuid.New(), node, now); err == nil {
		t.Fatal("an ack for a challenge that does not exist was recorded")
	}
	if ok, err := hub.HubAcmeAckSeen(ctx, newest, uuid.New(), now, now); err != nil || ok {
		t.Fatalf("seen for a node that never acked: %v %v", ok, err)
	}
	// O5-r1-2: a sighting taken after an older ack than the row's is not written.
	if ok, err := hub.HubAcmeAckSeen(ctx, newest, node, now.Add(time.Second), now.Add(-time.Second)); err != nil || ok {
		t.Fatalf("seen over another ack: %v %v", ok, err)
	}
	if ok, err := hub.HubAcmeAckSeen(ctx, newest, node, now.Add(time.Second), now); err != nil || !ok {
		t.Fatalf("seen: %v %v", ok, err)
	}
	if ok, err := hub.HubAcmeReady(ctx, newest, now.Add(2*time.Second)); err != nil || !ok {
		t.Fatalf("ready: %v %v", ok, err)
	}
	if ok, err := hub.HubAcmeReady(ctx, newest, now.Add(3*time.Second)); err != nil || ok {
		t.Fatalf("ready twice: %v %v", ok, err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		c, err := g.AcmeChallengeGet(newest)
		if err != nil || c.ReadyAt == nil || len(c.Needed) != 1 || c.Needed[0] != node {
			return fmt.Errorf("the worker reads %+v: %v", c, err)
		}
		acks, err := g.AcmeAcks(newest)
		if err != nil || len(acks) != 1 || acks[0].SeenAt == nil {
			return fmt.Errorf("acks %v: %v", acks, err)
		}
		return nil
	})
}

// The hub reads the wildcard rows of any source with the flag of certificate_revocations (p6-ops 5.5), as its own login: it can see the one column
// of the revocations it was granted, and an issued row comes with its sealed key like an uploaded one.
func TestP6HubWildcardRowsReadIssuedRowsAndTheRevokedFlag(t *testing.T) {
	ctx, db := p6Setup(t)
	hub := db.Store(ctx, t, store.RoleHub)
	super, err := db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(context.Background()) })
	ins := func(source, state string, key []byte, slot any) (id uuid.UUID) {
		if err := super.QueryRow(ctx, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, source, names, issue_slot)
			VALUES ('wildcard', 'x', $1, now() - interval '1 day', now() + interval '60 days', $2, $3, '{}', $4) RETURNING id`, key, state, source, slot).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	uploaded := ins("uploaded", "active", []byte{1}, nil)
	issued := ins("issued", "active", []byte{2}, 1)
	revoked := ins("issued", "active", []byte{3}, 2)
	ins("uploaded", "retired", []byte{4}, nil) // not active
	ins("uploaded", "active", nil, nil)        // no key to serve
	if _, err := super.Exec(ctx, `INSERT INTO ctrlz.certificate_revocations (certificate_id, reason) VALUES ($1, 'superseded')`, revoked); err != nil {
		t.Fatal(err)
	}
	rows, err := hub.HubWildcardRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID]bool{}
	for _, r := range rows {
		got[r.ID] = r.Revoked
		if len(r.SealedKey) == 0 {
			t.Errorf("row %s came with no key", r.ID)
		}
	}
	if len(got) != 3 || got[uploaded] || got[issued] || !got[revoked] {
		t.Fatalf("rows %v: want the uploaded and the issued row unrevoked and the revoked one flagged, and no other", got)
	}
}
