package app_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The daily judge of the root of trust (p6-ops 4.2 item 5) over the real store and the worker's login: the alerts are inserted under the
// worker's grants, one open row for a kind and a key by the database's own index, and ended by ctrlz_fn.worker_alert_close. The fake
// database of internal/updates cannot say any of that. The boundaries of 90 and 30 days are held there.
//
// Mutations that fail it: an alert the worker's role may not insert; a key that worker_alert_close does not match; a kind left open after
// the next level or after a rotation; a second row on a later judgement.
func TestTheWorkerRaisesAndClosesTheTrustAlerts(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	h := newGeoHost(t)

	const day = 24 * time.Hour
	start := appclock.Now()
	rootPath := filepath.Join(h.trust, "root.json")
	// ends writes root.json again with these ends, counted from the start of the test: what a rotation leaves.
	ends := func(version uint64, root, bundle, policy, catalog time.Duration) {
		t.Helper()
		r, err := trust.ReadRootFile(rootPath)
		if err != nil {
			t.Fatal(err)
		}
		r.Version, r.ExpiresAt = version, start.Add(root).Unix()
		for _, g := range r.Roles {
			of := map[signv1.Role]time.Duration{signv1.Role_ROLE_BUNDLE: bundle, signv1.Role_ROLE_POLICY: policy, signv1.Role_ROLE_CATALOG: catalog}
			g.ExpiresAt = start.Add(of[g.Role]).Unix()
		}
		raw, err := trust.EncodeRoot(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rootPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var moved time.Duration
	e := updateWorkerAt(t, h, st, func() time.Time { return start.Add(moved) }, nil)

	// alerts is every trust alert row, open or ended, as "kind key severity state".
	alerts := func() string {
		t.Helper()
		var s string
		if err := d.Scan(ctx, `SELECT coalesce(string_agg(kind || ' ' || (params ->> 'key') || ' ' || severity || ' ' ||
			CASE WHEN resolved_at IS NULL THEN 'open' ELSE 'ended' END, ',' ORDER BY kind, params ->> 'key'), '')
			FROM ctrlz.alerts WHERE kind LIKE 'trust\_%'`, nil, &s); err != nil {
			t.Fatalf("read the alerts: %v", err)
		}
		return s
	}
	judge := func(step string, want ...string) {
		t.Helper()
		if err := e.Tick(ctx); err != nil {
			t.Fatalf("%s: tick: %v", step, err)
		}
		if got := alerts(); got != strings.Join(want, ",") {
			t.Fatalf("%s: trust alerts %q, want %q", step, got, strings.Join(want, ","))
		}
	}

	ends(2, 200*day, 60*day, -day, 20*day)
	judge("the first pass",
		"trust_critical catalog critical open", "trust_critical policy critical open", "trust_expiring bundle warning open")
	var version, expires string
	if err := d.Scan(ctx, `SELECT params ->> 'version', params ->> 'expires_at' FROM ctrlz.alerts WHERE kind = 'trust_expiring' AND params ->> 'key' = 'bundle'`,
		nil, &version, &expires); err != nil {
		t.Fatal(err)
	}
	if version != "2" || expires != strconv.FormatInt(start.Add(60*day).Unix(), 10) {
		t.Errorf("params version %s, expires_at %s", version, expires)
	}

	moved = 120 * day
	judge("120 days on",
		"trust_critical bundle critical open", "trust_critical catalog critical open", "trust_critical policy critical open",
		"trust_expiring bundle warning ended", "trust_expiring root warning open")

	ends(3, 1000*day, 1000*day, 500*day, 500*day)
	moved = 121 * day
	judge("after the rotation",
		"trust_critical bundle critical ended", "trust_critical catalog critical ended", "trust_critical policy critical ended",
		"trust_expiring bundle warning ended", "trust_expiring root warning ended")
}
