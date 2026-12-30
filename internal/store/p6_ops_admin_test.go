package store_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The reads and drops of ops_admin.go (the admin's routes of p6-ops 10.1) under the admin role, so a grant or a policy that the statement needs
// shows here and not first on a deployment. The handler tests run on a fake store and prove none of this.

func TestP6AdminBundleReads(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	stage := func(g store.GlobalTx, kind string, v int64) (uuid.UUID, error) {
		return g.BundleStage(store.BundleStage{Kind: kind, Version: v, SHA256: make([]byte, 32), ManifestSHA256: make([]byte, 32),
			StoreRef: fmt.Sprintf("%s/%d", kind, v), Origin: "upload", Signer: "panel", SizeBytes: 10})
	}
	var ids []uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		for _, k := range []struct {
			kind string
			v    int64
		}{{"geoip", 1}, {"geoip", 2}, {"node", 1}} {
			id, err := stage(g, k.kind, k.v)
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		b, err := g.BundleByID(ids[1])
		if err != nil || b.Kind != "geoip" || b.Version != 2 {
			return fmt.Errorf("by id: %+v %v", b, err)
		}
		if _, err := g.BundleByID(uuid.New()); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("a missing id: %v", err)
		}
		all, err := g.BundlesPage("", uuid.Nil, 10)
		if err != nil || len(all) != 3 || all[0].ID != ids[2] {
			return fmt.Errorf("every kind, newest first: %d rows (%v)", len(all), err)
		}
		geo, err := g.BundlesPage("geoip", uuid.Nil, 10)
		if err != nil || len(geo) != 2 {
			return fmt.Errorf("one kind: %d rows (%v)", len(geo), err)
		}
		next, err := g.BundlesPage("", all[0].ID, 10)
		if err != nil || len(next) != 2 || next[0].ID != ids[1] {
			return fmt.Errorf("the page after the first: %d rows (%v)", len(next), err)
		}
		return nil
	})
}

func TestP6AdminUploadLatestAndDelete(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	one, two := uuid.MustParse(p6Operator), uuid.MustParse(p6Operator2)
	sum := make([]byte, 32)
	var up uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if _, ok, err := g.BundleUploadLatestOf(one); err != nil || ok {
			return fmt.Errorf("an admin with no upload: %v %v", ok, err)
		}
		var err error
		up, err = g.BundleUploadStart(one, 10, sum)
		return err
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		u, ok, err := g.BundleUploadLatestOf(one)
		if err != nil || !ok || u.ID != up {
			return fmt.Errorf("latest of the owner: %+v %v %v", u, ok, err)
		}
		if _, ok, err := g.BundleUploadLatestOf(two); err != nil || ok {
			return fmt.Errorf("the other admin sees the upload: %v %v", ok, err)
		}
		// The other admin cannot drop it.
		if ok, err := g.BundleUploadDelete(two, up); err != nil || ok {
			return fmt.Errorf("the other admin dropped the upload: %v %v", ok, err)
		}
		return nil
	})
	// A received upload is the worker's and the admin cannot drop it; once the worker marks it failed it can go.
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if ok, err := g.BundleUploadChunk(one, up, 0); err != nil || !ok {
			return fmt.Errorf("chunk: %v %v", ok, err)
		}
		if ok, err := g.BundleUploadReceived(one, up); err != nil || !ok {
			return fmt.Errorf("received: %v %v", ok, err)
		}
		if ok, err := g.BundleUploadDelete(one, up); err != nil || ok {
			return fmt.Errorf("a received upload was dropped: %v %v", ok, err)
		}
		return nil
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		_, err := g.BundleUploadSetState(up, "failed", "bad_file")
		return err
	})
	global(t, ctx, admin, func(g store.GlobalTx) error {
		if ok, err := g.BundleUploadDelete(one, up); err != nil || !ok {
			return fmt.Errorf("a failed upload was kept: %v %v", ok, err)
		}
		return nil
	})
}

func TestP6AdminAcksRevocationsAndCertificates(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	worker := db.Store(ctx, t, store.RoleWorker)
	hub := db.Store(ctx, t, store.RoleHub)
	op := uuid.MustParse(p6Operator)
	now := time.Now()
	node := uuid.MustParse("00000000-0000-7000-8000-0000000000c1")
	if err := db.Exec(ctx, `INSERT INTO ctrlz.nodes (id, slot, name, status, dns_advertised_ip) VALUES ($1, 1, 'n1', 'active', '192.0.2.1')`, node); err != nil {
		t.Fatal(err)
	}
	var order uuid.UUID
	var ch1, ch2 uuid.UUID
	global(t, ctx, admin, func(g store.GlobalTx) error {
		var err error
		order, err = g.AcmeOrderQueue("wildcard", "issue", []string{"dns.example.test", "*.dns.example.test"}, op)
		return err
	})
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		if ch1, err = g.AcmeChallengeInsert(order, "_acme-challenge.dns.example.test", strings.Repeat("A", 43), now.Add(30*time.Minute)); err != nil {
			return err
		}
		ch2, err = g.AcmeChallengeInsert(order, "_acme-challenge.verify.dns.example.test", strings.Repeat("B", 43), now.Add(30*time.Minute))
		return err
	})
	global(t, ctx, hub, func(g store.GlobalTx) error {
		for _, ch := range []uuid.UUID{ch1, ch2} {
			if err := g.AcmeChallengeSetNeeded(ch, []uuid.UUID{node}); err != nil {
				return err
			}
			if err := g.AcmeAckRecord(ch, node, now); err != nil {
				return err
			}
		}
		_, err := g.AcmeAckSeen(ch2, node, now.Add(time.Second), now)
		return err
	})
	// A node that acked two challenges of one order shows once (the GROUP BY of the statement), with its sighting.
	global(t, ctx, admin, func(g store.GlobalTx) error {
		acks, err := g.AcmeOrderAcks([]uuid.UUID{order, uuid.New()})
		if err != nil || len(acks) != 1 || acks[0].OrderID != order || acks[0].NodeID != node || acks[0].Name != "n1" || acks[0].SeenAt == nil {
			return fmt.Errorf("acks %+v: %v", acks, err)
		}
		if acks, err = g.AcmeOrderAcks(nil); err != nil || len(acks) != 0 {
			return fmt.Errorf("acks of no order: %+v %v", acks, err)
		}
		return nil
	})

	in := store.IssuedInsert{Kind: "wildcard", ChainPEM: "pem", SealedKey: []byte{1}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(60 * 24 * time.Hour),
		Names: []string{"dns.example.test"}, ACMECA: "letsencrypt"}
	var cert uuid.UUID
	global(t, ctx, worker, func(g store.GlobalTx) error {
		var err error
		cert, err = g.CertIssuedInsert(in)
		return err
	})
	global(t, ctx, admin, func(g store.GlobalTx) error { return g.RevocationRequest(cert, "superseded", op) })
	global(t, ctx, admin, func(g store.GlobalTx) error {
		c, err := g.CertByID(cert)
		if err != nil || c.ID != cert || c.Kind != "wildcard" || c.ACMECA != "letsencrypt" {
			return fmt.Errorf("cert by id: %+v %v", c, err)
		}
		if _, err := g.CertByID(uuid.New()); !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("a missing certificate: %v", err)
		}
		revs, err := g.RevocationsFor([]uuid.UUID{cert, uuid.New()})
		if err != nil || len(revs) != 1 || revs[cert].Reason != "superseded" {
			return fmt.Errorf("revocations %+v: %v", revs, err)
		}
		return nil
	})
}
