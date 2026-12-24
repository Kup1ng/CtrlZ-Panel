package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// The store methods of migration 0117 (acme.go, certs_issued.go, bundles.go), each as the role it is meant for, against the migrated schema.
// The grants and policies themselves are the catalog tests; this proves that a method's statement runs under its role's grants and says what
// its doc says (the claim without waiting, the lowest free slot, the activation that keeps the previous version).

const p6Operator = "00000000-0000-7000-8000-0000000000e1"  // the admin the catalog seed makes
const p6Operator2 = "00000000-0000-7000-8000-0000000000e2" // a second admin, for what must not cross from one admin to the other

func p6Setup(t *testing.T) (context.Context, *testpg.DB) {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	if err := db.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash, password_expires_at) VALUES ($1, 'op', 'argon2id$x', now() + interval '1 day')`, p6Operator); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash, password_expires_at) VALUES ($1, 'op2', 'argon2id$x', now() + interval '1 day')`, p6Operator2); err != nil {
		t.Fatal(err)
	}
	return ctx, db
}

func global(t *testing.T, ctx context.Context, s *store.Store, fn func(store.GlobalTx) error) {
	t.Helper()
	if err := s.WithGlobal(ctx, store.TxOpts{}, fn); err != nil {
		t.Fatal(err)
	}
}

func TestP6AcmeOrderLifeAndChallenges(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	op := uuid.MustParse(p6Operator)
	names := []string{"dns.example.test", "*.dns.example.test"}

	var first uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		if first, err = g.AcmeOrderQueue("wildcard", "issue", names, op); err != nil {
			return err
		}
		return nil
	})
	// A second order of the name set is refused while the first is open, and a test beside it is not.
	err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.AcmeOrderQueue("wildcard", "renew", names, op)
		return err
	})
	if !errors.Is(err, store.ErrAcmeOrderOpen) {
		t.Fatalf("a second open order: %v, want ErrAcmeOrderOpen", err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		_, err := g.AcmeOrderQueue("wildcard", "test", names, uuid.Nil)
		return err
	})

	// timestamptz keeps microseconds, so the clock is cut to them: a stored time read back is then Equal to the one written.
	now := time.Now().Truncate(time.Microsecond)
	var claimed store.AcmeOrder
	global(t, ctx, worker, func(g store.GlobalTx) error {
		o, ok, err := g.AcmeOrderClaim(now)
		if err != nil || !ok {
			return fmt.Errorf("claim: %v %v", ok, err)
		}
		claimed = o
		_, err = g.AcmeOrderSet(o.ID, store.AcmeOrderUpdate{State: "presenting", CA: "letsencrypt"})
		return err
	})
	if claimed.ID != first || claimed.RequestedBy.String() != p6Operator {
		t.Errorf("the worker claimed %s (by %s), want the first order %s", claimed.ID, claimed.RequestedBy, first)
	}
	// One order of a later time stays out of reach until it is due.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		_, err := g.AcmeOrderSet(first, store.AcmeOrderUpdate{State: "queued", CA: "letsencrypt", NextTryAt: ptrTime(now.Add(time.Hour))})
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		o, ok, err := g.AcmeOrderClaim(now)
		if err != nil || !ok || o.Purpose != "test" {
			t.Errorf("the claim at now is %v %v %q, want the queued test and not the one an hour away", ok, err, o.Purpose)
		}
		n, err := g.AcmeOrdersRequeue(10)
		if err != nil || n != 0 {
			t.Errorf("requeue with nothing interrupted: %d, %v", n, err)
		}
		return nil
	})

	// A challenge, the hub reading the newest open ones by exact name, an ack and the order's end taking them with it.
	var ch uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		ch, err = g.AcmeChallengeInsert(first, "_acme-challenge.dns.example.test", strings.Repeat("A", 43), now.Add(30*time.Minute))
		if err != nil {
			return err
		}
		_, err = g.AcmeChallengeInsert(first, "_acme-challenge.other.example.test", strings.Repeat("B", 43), now.Add(30*time.Minute))
		return err
	})
	node := uuid.MustParse("00000000-0000-7000-8000-0000000000c1")
	if err := db.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, 1, 'n1', 'active', '192.0.2.1')`, node); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, hub, func(g store.GlobalTx) error {
		rows, err := g.AcmeChallengesForHub(now, []string{"_acme-challenge.dns.example.test"}, 16)
		if err != nil || len(rows) != 1 || rows[0].ID != ch || rows[0].Value != strings.Repeat("A", 43) {
			return fmt.Errorf("the hub reads %d rows: %v", len(rows), err)
		}
		if rows, err = g.AcmeChallengesForHub(now.Add(time.Hour), []string{"_acme-challenge.dns.example.test"}, 16); err != nil || len(rows) != 0 {
			return fmt.Errorf("the hub reads %d expired rows: %v", len(rows), err)
		}
		if err := g.AcmeChallengeSetNeeded(ch, []uuid.UUID{node}); err != nil {
			return err
		}
		if err := g.AcmeAckRecord(ch, node, now); err != nil {
			return err
		}
		if ok, err := g.AcmeAckSeen(ch, node, now.Add(time.Millisecond), now); err != nil || !ok {
			return fmt.Errorf("first seen: %v %v", ok, err)
		}
		if err := g.AcmeAckRecord(ch, node, now.Add(time.Second)); err != nil { // the stream came back
			return err
		}
		// O5-r1-3: the hub asks again from nothing, so the row no longer says the node was seen.
		if acks, err := g.AcmeAcks(ch); err != nil || len(acks) != 1 || acks[0].SeenAt != nil || !acks[0].AckedAt.Equal(now.Add(time.Second)) {
			return fmt.Errorf("a repeated ack leaves %+v: %v", acks, err)
		}
		// O5-r1-2: a sighting taken after the first ack but written after the repeated one must not put seen_at back.
		if ok, err := g.AcmeAckSeen(ch, node, now.Add(1500*time.Millisecond), now); err != nil || ok {
			return fmt.Errorf("a stale sighting was written: %v %v", ok, err)
		}
		if acks, err := g.AcmeAcks(ch); err != nil || len(acks) != 1 || acks[0].SeenAt != nil {
			return fmt.Errorf("a stale sighting left %+v: %v", acks, err)
		}
		if ok, err := g.AcmeAckSeen(ch, node, now.Add(2*time.Second), now.Add(time.Second)); err != nil || !ok {
			return fmt.Errorf("seen: %v %v", ok, err)
		}
		if ok, err := g.AcmeChallengeReady(ch, now.Add(3*time.Second)); err != nil || !ok {
			return fmt.Errorf("ready: %v %v", ok, err)
		}
		if ok, err := g.AcmeChallengeReady(ch, now.Add(4*time.Second)); err != nil || ok {
			return fmt.Errorf("ready twice: %v %v", ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		c, err := g.AcmeChallengeGet(ch)
		if err != nil || c.ReadyAt == nil || len(c.Needed) != 1 || c.Needed[0] != node {
			return fmt.Errorf("the worker reads %+v: %v", c, err)
		}
		acks, err := g.AcmeAcks(ch)
		if err != nil || len(acks) != 1 || acks[0].SeenAt == nil {
			return fmt.Errorf("the worker reads %d acks (%v): %v", len(acks), acks, err)
		}
		return nil
	})

	// The end of an order (O2-r2-1): a done order gets its finish time from the statement when the caller names none, and a failed one whose
	// given time is an hour before the row's own is held to created_at, so neither write meets acme_orders_finished_check (23514).
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.AcmeOrderSet(first, store.AcmeOrderUpdate{State: "done", CA: "letsencrypt"}); err != nil || !ok {
			return fmt.Errorf("done with no finish time: %v %v", ok, err)
		}
		o, err := g.AcmeOrderGet(first)
		if err != nil || o.State != "done" || o.FinishedAt == nil || o.FinishedAt.Before(o.CreatedAt) {
			return fmt.Errorf("a done order reads %+v: %v", o, err)
		}
		return nil
	})
	var second uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		second, err = g.AcmeOrderQueue("wildcard", "renew", names, op) // the first one is closed, so the name set is free again
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		o, err := g.AcmeOrderGet(second)
		if err != nil {
			return err
		}
		early := o.CreatedAt.Add(-time.Hour)
		if ok, err := g.AcmeOrderSet(second, store.AcmeOrderUpdate{State: "failed", CA: "letsencrypt", ErrorCode: "x", FinishedAt: &early}); err != nil || !ok {
			return fmt.Errorf("failed with a finish time before creation: %v %v", ok, err)
		}
		if o, err = g.AcmeOrderGet(second); err != nil || o.FinishedAt == nil || o.FinishedAt.Before(o.CreatedAt) {
			return fmt.Errorf("a failed order reads %+v: %v", o, err)
		}
		return nil
	})
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestP6AcmeSettingsAndAccounts(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	at := time.Now()
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if err := g.AcmeSettingsSet(true, "zerossl", true, false); err != nil {
			return err
		}
		accs, err := g.AcmeAccountsAdmin()
		if err != nil || len(accs) != 3 {
			return fmt.Errorf("%d accounts: %v", len(accs), err)
		}
		if ok, err := g.AcmeAccountSetEAB("zerossl", "kid", []byte{1, 2}); err != nil || !ok {
			return fmt.Errorf("eab: %v %v", ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if err := g.AcmeSightingsSet(store.AcmeSightings{CAAPanelSeenAt: &at, CAAPanelSeenFor: "panel.example.test https://acme.example.test/acct/1",
			CNAMEAdminSeenFor: "admin.example.test dns.example.test", DNSCheckedAt: &at}); err != nil {
			return err
		}
		s, err := g.AcmeSettingsGet()
		if err != nil || !s.Enabled || s.CA != "zerossl" || !s.AutoPanel || s.CAAPanelSeenAt == nil || s.CAAAdminSeenAt != nil ||
			s.CAAPanelSeenFor != "panel.example.test https://acme.example.test/acct/1" || s.CAAAdminSeenFor != "" ||
			s.CNAMEAdminSeenFor != "admin.example.test dns.example.test" || s.CNAMEPanelSeenFor != "" {
			return fmt.Errorf("settings %+v: %v", s, err)
		}
		// The terms: the worker writes the link, the admin accepts that link and no other.
		_, err = g.AcmeAccountWorkerSet("letsencrypt", store.AcmeAccountWrite{TermsURL: "https://terms.example/v1", State: "terms"})
		return err
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if ok, err := g.AcmeAccountAccept("letsencrypt", "https://terms.example/v0", op, at); err != nil || ok {
			return fmt.Errorf("an accept of other terms: %v %v", ok, err)
		}
		if ok, err := g.AcmeAccountAccept("letsencrypt", "https://terms.example/v1", op, at); err != nil || !ok {
			return fmt.Errorf("accept: %v %v", ok, err)
		}
		if ok, err := g.AcmeAccountRequestDeactivate("letsencrypt", at); err != nil || !ok {
			return fmt.Errorf("deactivate: %v %v", ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		accs, err := g.AcmeAccountsWorkerLock()
		if err != nil {
			return err
		}
		for _, a := range accs {
			switch a.CA {
			case "letsencrypt":
				if a.AcceptedTermsURL != "https://terms.example/v1" || a.AcceptedBy != op || a.DeactivateRequestedAt == nil {
					return fmt.Errorf("the account row is %+v", a.AcmeAccount)
				}
			case "zerossl":
				if a.EABKid != "kid" || len(a.EABHMACCT) != 2 {
					return fmt.Errorf("the EAB of the zerossl row is %+v", a)
				}
			}
		}
		return nil
	})
}

func TestP6CertificateSlotsAndRevocation(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	op := uuid.MustParse(p6Operator)
	in := store.IssuedInsert{Kind: "wildcard", ChainPEM: "pem", SealedKey: []byte{1}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour),
		Names: []string{"dns.example.test"}, ACMECA: "letsencrypt"}
	var ids []uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for i := 0; i < 32; i++ {
			id, err := g.CertIssuedInsert(in)
			if err != nil {
				return fmt.Errorf("row %d: %w", i+1, err)
			}
			ids = append(ids, id)
		}
		return nil
	})
	err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { _, err := g.CertIssuedInsert(in); return err })
	if !errors.Is(err, store.ErrCertSlotsFull) {
		t.Fatalf("the 33rd active row: %v, want ErrCertSlotsFull", err)
	}
	// A row that ends frees its slot, and the next row takes the lowest one.
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.CertSetState(ids[4], "retired"); err != nil || !ok {
			return fmt.Errorf("retire: %v %v", ok, err)
		}
		n, err := g.CertSlotsUsed("wildcard")
		if err != nil || n != 31 {
			return fmt.Errorf("slots used %d: %v", n, err)
		}
		id, err := g.CertIssuedInsert(in)
		if err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	})
	var slot int
	if err := db.Scan(ctx, `SELECT issue_slot FROM ctrlz.certificates WHERE id = $1`, []any{ids[32]}, &slot); err != nil || slot != 5 {
		t.Errorf("the new row took slot %d (%v), want the freed 5", slot, err)
	}
	// A revocation: the admin asks for an active row, once; the worker records the outcome; a retired row cannot be asked for.
	global(t, ctx, admin, func(g store.GlobalTx) error { return g.RevocationRequest(ids[0], "key_compromise", op) })
	err = admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.RevocationRequest(ids[0], "superseded", op) })
	if !errors.Is(err, store.ErrRevocationExists) {
		t.Errorf("a second request: %v, want ErrRevocationExists", err)
	}
	err = admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.RevocationRequest(ids[4], "superseded", op) })
	if !errors.Is(err, store.ErrPermission) {
		t.Errorf("a request for a retired row: %v, want ErrPermission", err)
	}
	now := time.Now()
	global(t, ctx, worker, func(g store.GlobalTx) error {
		due, err := g.RevocationsDue(now, 10)
		if err != nil || len(due) != 1 || due[0].CertificateID != ids[0] {
			return fmt.Errorf("due %v: %v", due, err)
		}
		next := now.Add(6 * time.Hour)
		if _, err := g.RevocationOutcome(ids[0], &next, nil, "acme_unreachable"); err != nil {
			return err
		}
		if due, err = g.RevocationsDue(now, 10); err != nil || len(due) != 0 {
			return fmt.Errorf("due after a try %v: %v", due, err)
		}
		of, err := g.RevocationsOf([]uuid.UUID{ids[0], ids[1]})
		if err != nil || !of[ids[0]] || of[ids[1]] {
			return fmt.Errorf("revocations of %v: %v", of, err)
		}
		return nil
	})
}

func TestP6BundleLifeAndUpdateStatus(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	op := uuid.MustParse(p6Operator)
	at := time.Now()
	stage := func(g store.GlobalTx, v int64) (uuid.UUID, error) {
		return g.BundleStage(store.BundleStage{Kind: "geoip", Version: v, SHA256: make([]byte, 32), ManifestSHA256: make([]byte, 32),
			StoreRef: fmt.Sprintf("geoip/%d", v), Origin: "upload", Signer: "panel", SizeBytes: 10})
	}
	var id1, id2, id3 uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		if id1, err = stage(g, 1); err != nil {
			return err
		}
		if id2, err = stage(g, 2); err != nil {
			return err
		}
		id3, err = stage(g, 3)
		return err
	})
	err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { _, err := stage(g, 2); return err })
	if !errors.Is(err, store.ErrBundleVersionConflict) {
		t.Fatalf("a staged version again: %v", err)
	}
	// Activate 1, then 2 (1 becomes previous), then 3 (2 previous, 1 staged again): never two active and never two previous.
	for _, v := range []int64{1, 2, 3} {
		global(t, ctx, worker, func(g store.GlobalTx) error { return g.BundleActivate("geoip", v, at) })
	}
	global(t, ctx, hub, func(g store.GlobalTx) error {
		live, err := g.BundlesLive()
		if err != nil || len(live) != 2 {
			return fmt.Errorf("%d live rows: %v", len(live), err)
		}
		if live[0].Version != 3 || live[0].State != "active" || live[1].Version != 2 || live[1].State != "previous" {
			return fmt.Errorf("live rows %v %v / %v %v", live[0].Version, live[0].State, live[1].Version, live[1].State)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		if ok, err := g.BundleDelete(id3); err != nil || ok {
			return fmt.Errorf("the active version was deleted: %v %v", ok, err)
		}
		if ok, err := g.BundleDelete(id1); err != nil || !ok {
			return fmt.Errorf("the staged version was kept: %v %v", ok, err)
		}
		if err := g.BundleActivate("geoip", 9, at); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("activating a version that is none: %v", err)
		}
		_ = id2
		return nil
	})
	// A rollback: the previous version (2) becomes active again and the active one (3) takes its place, with no unique violation on the way.
	global(t, ctx, worker, func(g store.GlobalTx) error { return g.BundleActivate("geoip", 2, at) })
	global(t, ctx, hub, func(g store.GlobalTx) error {
		live, err := g.BundlesLive()
		if err != nil || len(live) != 2 {
			return fmt.Errorf("%d live rows after the rollback: %v", len(live), err)
		}
		if live[0].Version != 3 || live[0].State != "previous" || live[1].Version != 2 || live[1].State != "active" {
			return fmt.Errorf("live rows after the rollback %v %v / %v %v", live[0].Version, live[0].State, live[1].Version, live[1].State)
		}
		return nil
	})

	// A failed row is never put into use (O2-r2-2): the refusal leaves the live pair as the rollback made it.
	var id4 uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		if id4, err = stage(g, 4); err != nil {
			return err
		}
		ok, err := g.BundleSetState(id4, "failed", nil, "files_missing")
		if err != nil || !ok {
			return fmt.Errorf("failing version 4: %v %v", ok, err)
		}
		return nil
	})
	if err := worker.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return g.BundleActivate("geoip", 4, at) }); !errors.Is(err, store.ErrBundleNotActivatable) {
		t.Fatalf("activating a failed version: %v, want ErrBundleNotActivatable", err)
	}
	global(t, ctx, hub, func(g store.GlobalTx) error {
		live, err := g.BundlesLive()
		if err != nil || len(live) != 2 || live[0].Version != 3 || live[0].State != "previous" || live[1].Version != 2 || live[1].State != "active" {
			return fmt.Errorf("live rows after the refusal %+v: %v", live, err)
		}
		return nil
	})

	// Requests and uploads.
	var req uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		req, err = g.BundleRequestCreate(store.BundleRequest{Action: "activate", Kind: "geoip", Version: 2, CreatedBy: op})
		if err != nil {
			return err
		}
		_, err = g.BundleUploadStart(op, 1<<20, nil)
		return err
	})
	err = admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { _, err := g.BundleUploadStart(op, 1, nil); return err })
	if !errors.Is(err, store.ErrUploadOpen) {
		t.Errorf("a second open upload: %v", err)
	}
	var up store.BundleUpload
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var ok bool
		var err error
		if up, ok, err = g.BundleUploadOpenOf(op); err != nil || !ok {
			return fmt.Errorf("open upload: %v %v", ok, err)
		}
		if ok, err := g.BundleUploadChunk(op, up.ID, 1); err != nil || ok {
			return fmt.Errorf("a skipped chunk was counted: %v %v", ok, err)
		}
		if ok, err := g.BundleUploadChunk(op, up.ID, 0); err != nil || !ok {
			return fmt.Errorf("chunk 0: %v %v", ok, err)
		}
		// Another admin's upload is not found, cannot be fed a chunk and cannot be closed (10.1).
		other := uuid.MustParse(p6Operator2)
		if _, err := g.BundleUploadGetOf(other, up.ID); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("another admin reads the upload: %v", err)
		}
		if ok, err := g.BundleUploadChunk(other, up.ID, 1); err != nil || ok {
			return fmt.Errorf("another admin fed a chunk: %v %v", ok, err)
		}
		if ok, err := g.BundleUploadReceived(other, up.ID); err != nil || ok {
			return fmt.Errorf("another admin closed the upload: %v %v", ok, err)
		}
		if got, err := g.BundleUploadGetOf(op, up.ID); err != nil || got.NextChunk != 1 || got.State != "open" {
			return fmt.Errorf("the owner reads %+v: %v", got, err)
		}
		if ok, err := g.BundleUploadReceived(op, up.ID); err != nil || !ok {
			return fmt.Errorf("the owner closes the upload: %v %v", ok, err)
		}
		return nil
	})
	// The state of an upload after that is the worker's alone (O2-r2-3): the admin's grant holds no error_code. Its own transaction, because a refused statement aborts one.
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.BundleUploadSetState(up.ID, "failed", "forged")
		return err
	}); !errors.Is(err, store.ErrPermission) {
		t.Fatalf("the admin sets the state of an upload: %v, want ErrPermission", err)
	}
	global(t, ctx, worker, func(g store.GlobalTx) error {
		r, ok, err := g.BundleRequestNext()
		if err != nil || !ok || r.ID != req || r.Version != 2 {
			return fmt.Errorf("next request %+v %v %v", r, ok, err)
		}
		if done, err := g.BundleRequestDone(r.ID, at, "ok"); err != nil || !done {
			return fmt.Errorf("done: %v %v", done, err)
		}
		if _, ok, err := g.BundleRequestNext(); err != nil || ok {
			return fmt.Errorf("another request: %v %v", ok, err)
		}
		u, ok, err := g.BundleUploadNextReceived()
		if err != nil || !ok || u.ID != up.ID || u.NextChunk != 1 {
			return fmt.Errorf("next upload %+v %v %v", u, ok, err)
		}
		_, err = g.BundleUploadSetState(u.ID, "taken", "")
		return err
	})

	// Wants and status.
	node := uuid.MustParse("00000000-0000-7000-8000-0000000000c1")
	if err := db.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, 1, 'n1', 'active', '192.0.2.1')`, node); err != nil {
		t.Fatal(err)
	}
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if err := g.NodeBundleWantSet(node, "geoip", 2, op); err != nil {
			return err
		}
		return g.NodeBundleWantSet(node, "geoip", 3, op) // replaces
	})
	global(t, ctx, hub, func(g store.GlobalTx) error {
		w, err := g.NodeBundleWantsOf(node)
		if err != nil || len(w) != 1 || w[0].Version != 3 {
			return fmt.Errorf("wants %v: %v", w, err)
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if ok, err := g.NodeBundleWantClear(node, "geoip"); err != nil || !ok {
			return fmt.Errorf("clear: %v %v", ok, err)
		}
		_, err := g.UpdateStatusEnable("os", false)
		return err
	})
	v := int64(3)
	global(t, ctx, worker, func(g store.GlobalTx) error {
		ok, err := g.UpdateStatusSet(store.UpdateClass{Class: "geoip", State: "ok", Online: true, ActiveVersion: &v, LastOKAt: &at, LastTryAt: &at})
		if err != nil || !ok {
			return fmt.Errorf("status: %v %v", ok, err)
		}
		all, err := g.UpdateStatusAll()
		if err != nil || len(all) != 10 {
			return fmt.Errorf("%d classes: %v", len(all), err)
		}
		for _, c := range all {
			switch c.Class {
			case "geoip":
				if c.State != "ok" || !c.Online || c.ActiveVersion == nil || *c.ActiveVersion != 3 {
					return fmt.Errorf("geoip row %+v", c)
				}
			case "os":
				if c.Enabled {
					return fmt.Errorf("os is still enabled")
				}
			}
		}
		return nil
	})
}
