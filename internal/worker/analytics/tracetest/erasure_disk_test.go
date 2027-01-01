package tracetest

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	wa "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
)

// TestAnErasureWaitsForTheRewriteOnTheRealServer (p5-analytics 7.3, T407-admin-C1) runs the two nights a fake can not vouch for: what the
// real server says of the parts after a DELETE, and whether the mask is gone after the rewrite the janitor asks for. Only the free space
// of the disk is made up, because the test can not fill the runner's.
//
// It fails when the account purge is called done while a partition with its rows is still masked, and when the night that rewrites does
// not start the 31 days (the parts it leaves to their TTL must not count as left).
func TestAnErasureWaitsForTheRewriteOnTheRealServer(t *testing.T) {
	env := authtest.New(t, cluster)
	lab := startCHLab(t)
	ctx, cancel := context.WithTimeout(env.Ctx, 5*time.Minute)
	defer cancel()
	gone, kept := env.A, env.B
	st := wa.NewStore(env.Worker(t))
	lab.seed(gone.Tenant, gone.Endpoint, gone.Profile, gone.Profile2, 1)
	lab.seed(kept.Tenant, kept.Endpoint, kept.Profile, kept.Profile2, 2)

	env.Exec(t, `UPDATE ctrlz.analytics_purges SET before_ts = now() - interval '400 days'`)
	env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 1 WHERE id = $1`, gone.Tenant)
	if err := st.AccountPurgeOpen(ctx, gone.Tenant, time.Now().Add(24*time.Hour), time.Now()); err != nil {
		t.Fatalf("open the account purge: %v", err)
	}

	server, err := wa.Connect(lab.addr, "ctrlz_janitor", lab.pw["janitor"], nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := &disk{CH: server, free: 1 << 30}
	var later time.Duration
	jan, err := wa.New(wa.Config{Store: st, CH: ch, Log: quiet(), Holder: "t407", Poll: 100 * time.Millisecond,
		Now: func() time.Time { return time.Now().Add(later) }})
	if err != nil {
		t.Fatal(err)
	}
	night := func(after time.Duration) {
		t.Helper()
		later = after
		if err := jan.Night(ctx); err != nil {
			t.Fatalf("the night %v after the first: %v", after, err)
		}
	}
	row := func() (masked, clean, done bool) {
		env.Scan(t, `SELECT masked_at IS NOT NULL, applied_ts IS NOT NULL, done_at IS NOT NULL FROM ctrlz.analytics_purges
			WHERE tenant_id = $1 AND reason = 'account'`, []any{gone.Tenant}, &masked, &clean, &done)
		return masked, clean, done
	}
	// The masked partitions of the aggregates: the ones a night has to rewrite, and the ones it leaves to a TTL that ends within 31 days.
	aggMasked := func() (owed, ttlLeft []wa.Part) {
		t.Helper()
		parts, err := server.MaskedParts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range parts {
			if end, ok := wa.DropsBy(p.Table, p.PartitionID); ok && end.Before(time.Now().Add(later+31*24*time.Hour)) {
				ttlLeft = append(ttlLeft, p)
			} else {
				owed = append(owed, p)
			}
		}
		return owed, ttlLeft
	}

	// The rule that leaves a partition to its TTL reads the partition key of the real server, and never names a time before the last expiry
	// the server holds for it. system.parts is read as the janitor, the one user of the product that is granted it (users.xml): the
	// migrator owns the tables and holds no right on a system table.
	keys, err := lab.connAs("janitor").Query(ctx, `SELECT table, partition_id, max(delete_ttl_info_max) FROM system.parts WHERE database = 'ctrlz' AND active
		AND table IN ('agg_counts', 'agg_category', 'agg_reason', 'agg_geo', 'agg_domain') GROUP BY table, partition_id`)
	if err != nil {
		t.Fatalf("read the partitions: %v", err)
	}
	seen := map[string]bool{}
	for keys.Next() {
		var table, id string
		var last time.Time
		if err := keys.Scan(&table, &id, &last); err != nil {
			t.Fatalf("read a partition: %v", err)
		}
		seen[table] = true
		if end, ok := wa.DropsBy(table, id); !ok || last.After(end) {
			t.Fatalf("%s partition %q drops by %v (%v), and the server holds a row of it until %v", table, id, end, ok, last)
		}
	}
	if err := keys.Err(); err != nil || len(seen) != 5 {
		t.Fatalf("partitions of %d aggregate tables: %v", len(seen), err)
	}

	night(0)
	if masked, clean, done := row(); !masked || clean || done {
		t.Fatalf("after the first night with a full disk: masked=%v clean=%v done=%v, want true false false", masked, clean, done)
	}
	if owed, _ := aggMasked(); len(owed) == 0 {
		t.Fatal("no aggregate partition holds a mask: the rest of the test would be blind")
	}
	// The other tenant's Clear, on a later night: its DELETE rewrites every part of the tables, this purge's masked ones included.
	env.Exec(t, `INSERT INTO ctrlz.analytics_purges (id, tenant_id, endpoint_id, scope, before_ts, reason) VALUES ($1, $2, $3, 'all', now() + interval '1 minute', 'clear')`,
		uuid.New(), kept.Tenant, kept.Endpoint)
	night(32 * 24 * time.Hour)
	if _, clean, done := row(); clean || done {
		t.Fatalf("32 days on with the disk still full: clean=%v done=%v, want neither", clean, done)
	}

	ch.free = 150 << 30
	night(33 * 24 * time.Hour)
	owed, ttlLeft := aggMasked()
	if len(owed) != 0 {
		t.Fatalf("aggregate partitions still hold a mask after a night with room to rewrite: %+v", owed)
	}
	if _, clean, done := row(); !clean || done {
		t.Fatalf("after the night that rewrote: clean=%v done=%v, want true false", clean, done)
	}
	// The server's clock does not move with the janitor's, so what its TTL would have dropped in these weeks is dropped here.
	migrator := lab.connAs("migrator")
	for _, part := range ttlLeft {
		if err := migrator.Exec(ctx, "ALTER TABLE ctrlz."+part.Table+" DROP PARTITION ID '"+part.PartitionID+"'"); err != nil {
			t.Fatalf("drop what the TTL drops: %v", err)
		}
	}
	night(63 * 24 * time.Hour)
	if _, _, done := row(); done {
		t.Fatal("done 30 days after the rewrite")
	}
	night(65 * 24 * time.Hour)
	if _, _, done := row(); !done {
		t.Fatal("not done 32 days after the rewrite")
	}
}

// disk is the real server with a free space of the test's choosing.
type disk struct {
	wa.CH
	free uint64
}

func (d *disk) Disk(context.Context) (wa.Disk, error) {
	return wa.Disk{Free: d.free, Total: 200 << 30}, nil
}
