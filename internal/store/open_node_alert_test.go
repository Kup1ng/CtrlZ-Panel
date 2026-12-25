package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// OpenNodeAlertSince answers only the asked kind, only open alerts, and each node's own opening time. Fails if the kind filter or the
// resolved_at filter is dropped, or if one node's row is read for another.
func TestOpenNodeAlertSince(t *testing.T) {
	ctx, db := p6Setup(t)
	admin := db.Store(ctx, t, store.RoleAdmin)
	n1 := uuid.MustParse("00000000-0000-7000-8000-0000000000c1")
	n2 := uuid.MustParse("00000000-0000-7000-8000-0000000000c2")
	n3 := uuid.MustParse("00000000-0000-7000-8000-0000000000c3")
	opened := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for _, q := range []struct {
		kind, key string
		resolved  bool
		at        time.Time
	}{
		{"xray_down", n1.String(), false, opened},
		{"xray_down", n2.String(), true, opened.Add(time.Hour)},       // closed: the core runs again
		{"nft_failed", n3.String(), false, opened.Add(2 * time.Hour)}, // another kind
		{"xray_down", "not-a-node", false, opened.Add(3 * time.Hour)}, // a key that is no node
	} {
		sql := `INSERT INTO ctrlz.alerts (severity, kind, params, created_at, resolved_at) VALUES ('critical', $1, jsonb_build_object('key', $2::text), $3, CASE WHEN $4 THEN now() END)`
		if err := db.Exec(ctx, sql, q.kind, q.key, q.at, q.resolved); err != nil {
			t.Fatal(err)
		}
	}
	global(t, ctx, admin, func(g store.GlobalTx) error {
		got, err := g.OpenNodeAlertSince(store.HubAlertXrayDown)
		if err != nil {
			return err
		}
		if len(got) != 1 || !got[n1].Equal(opened) {
			return fmt.Errorf("want only node 1 opened at %v, got %v", opened, got)
		}
		other, err := g.OpenNodeAlertSince(store.HubAlertNFTFailed)
		if err != nil {
			return err
		}
		if len(other) != 1 || other[n3].IsZero() {
			return fmt.Errorf("want only node 3 for nft_failed, got %v", other)
		}
		return nil
	})
}
