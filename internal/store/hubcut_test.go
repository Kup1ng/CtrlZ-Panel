package store_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The cut Endpoints of p4-nodes 7.6a with Postgres and the roles of production: the rows and the alerts the hub writes, what ends them,
// and what a rollout counts.

// cutWorld is two accounts, the two active nodes of the seed and one pending node.
type cutWorld struct {
	*fixture
	t          *testing.T
	hub        *store.Store
	n1, n2, n3 uuid.UUID
}

func newCutWorld(t *testing.T) *cutWorld {
	t.Helper()
	w := &cutWorld{
		fixture: newFixture(t), t: t,
		n1: uuid.MustParse("00000000-0000-7000-8000-0000000000c1"),
		n2: uuid.MustParse("00000000-0000-7000-8000-0000000000c2"),
		n3: uuid.New(),
	}
	w.hub = w.hubStore(t)
	w.exec(`INSERT INTO ctrlz.nodes (id, slot, name, status, spki_sha256) VALUES ($1, 3, 'n', 'pending', $2)`, w.n3, make([]byte, 32))
	return w
}

func (w *cutWorld) exec(sql string, args ...any) {
	w.t.Helper()
	if err := w.db.Exec(w.ctx, sql, args...); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
}

func (w *cutWorld) report(node, endpoint uuid.UUID, seq uint64, reason string, want store.HubCutOutcome) {
	w.t.Helper()
	got, err := w.hub.HubCutReport(w.ctx, node, endpoint, seq, reason)
	if err != nil {
		w.t.Fatal(err)
	}
	if got != want {
		w.t.Fatalf("report: outcome %d, want %d", got, want)
	}
}

// open is how many open alerts name the node, the Endpoint and the account, keyed as one.
func (w *cutWorld) open(node, endpoint, tenant uuid.UUID) int {
	return w.count(w.t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'endpoint_dns_cut' AND severity = 'critical' AND resolved_at IS NULL
		AND params = jsonb_build_object('key', $1::text || ':' || $2::text, 'node_id', $1::text, 'endpoint_id', $2::text, 'tenant_id', $3::text)`,
		node.String(), endpoint.String(), tenant.String())
}

// sweep is the second half of a pass of the hub: the alerts that no row bears out are ended.
func (w *cutWorld) sweep() int {
	w.t.Helper()
	n, err := w.hub.HubCutAlertsClose(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return n
}

// end is what a pass of the hub does for a cut that is over.
func (w *cutWorld) end(node, endpoint uuid.UUID) {
	w.t.Helper()
	if err := w.hub.HubCutClose(w.ctx, node, endpoint); err != nil {
		w.t.Fatal(err)
	}
	w.sweep()
}

type cutEndpoint struct{ id, tenant uuid.UUID }

// endpoints makes n Endpoints, of the two accounts in turn.
func (w *cutWorld) endpoints(n int) []cutEndpoint {
	w.t.Helper()
	out := make([]cutEndpoint, n)
	for i := range out {
		of, tenant := w.A.Endpoint, w.A.Tenant
		if i%2 == 1 {
			of, tenant = w.B.Endpoint, w.B.Tenant
		}
		out[i] = cutEndpoint{uuid.New(), tenant}
		resolver := strings.Repeat("c", 24) + string(rune('a'+i/26)) + string(rune('a'+i%26))
		w.exec(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id)
			SELECT tenant_id, $2, $3, type, $4, profile_id FROM ctrlz.endpoints WHERE id = $1`, of, out[i].id, fmt.Sprintf("cut-%d", i), resolver)
	}
	return out
}

// many is how many open shared alerts name the node and nothing else.
func (w *cutWorld) many(node uuid.UUID) int {
	return w.count(w.t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'endpoint_dns_cut_many' AND severity = 'critical' AND resolved_at IS NULL
		AND params = jsonb_build_object('key', $1::text, 'node_id', $1::text)`, node.String())
}

func (w *cutWorld) openAlerts() int {
	return w.count(w.t, `SELECT count(*) FROM ctrlz.alerts WHERE kind IN ('endpoint_dns_cut', 'endpoint_dns_cut_many') AND resolved_at IS NULL`)
}

func (w *cutWorld) ack(key string) {
	w.exec(`UPDATE ctrlz.alerts SET resolved_at = now() WHERE resolved_at IS NULL AND params ->> 'key' = $1`, key)
}

func (w *cutWorld) alerts() int {
	return w.count(w.t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'endpoint_dns_cut'`)
}

func (w *cutWorld) rows() map[[2]uuid.UUID]store.HubCutRow {
	w.t.Helper()
	list, err := w.hub.HubCutRows(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	out := map[[2]uuid.UUID]store.HubCutRow{}
	for _, r := range list {
		out[[2]uuid.UUID{r.Node, r.Endpoint}] = r
	}
	return out
}

func TestHubCutReportAlertsOnceForEachNodeAndEndpointOfTwoAccounts(t *testing.T) {
	w := newCutWorld(t)
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	// Catches: a second row or alert for the hourly repeat, and a repeat with a new seq and reason taken for a new cut.
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutSeen)
	w.report(w.n1, w.A.Endpoint, 9, "bad_section", store.HubCutSeen)
	// Catches: the alert keyed by the Endpoint alone (the second node would be silent) or by the node alone.
	w.report(w.n2, w.A.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	w.report(w.n1, w.B.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	// Catches: an id the panel does not know, or a node that is not active, opening something.
	w.report(w.n1, uuid.New(), 7, "hash_mismatch", store.HubCutUnknown)
	w.report(w.n3, w.B.Endpoint, 7, "hash_mismatch", store.HubCutUnknown)

	// Catches: the account of one Endpoint named in the alert of another's.
	if w.open(w.n1, w.A.Endpoint, w.A.Tenant) != 1 || w.open(w.n2, w.A.Endpoint, w.A.Tenant) != 1 || w.open(w.n1, w.B.Endpoint, w.B.Tenant) != 1 {
		t.Fatal("the alerts do not name their node, Endpoint and account")
	}
	if n := w.alerts(); n != 3 {
		t.Fatalf("%d alerts, want 3", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.node_quarantine WHERE section = 'policy_cut' AND cleared_at IS NULL`); n != 3 {
		t.Fatalf("%d open cut rows, want 3", n)
	}

	// An admin's ack stands while the cut does. Catches: the next repeat raising the alert anew each hour.
	w.exec(`UPDATE ctrlz.alerts SET resolved_at = now() WHERE params ->> 'key' = $1`, w.n1.String()+":"+w.A.Endpoint.String())
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutSeen)
	if w.open(w.n1, w.A.Endpoint, w.A.Tenant) != 0 {
		t.Fatal("an acknowledged alert came back while the cut stood")
	}

	// The end of one cut ends one alert. Catches: the close by node or by Endpoint alone, and a close function that misreads the item of a
	// row (hex) against the Endpoint of an alert (a uuid), which would end every alert.
	w.end(w.n1, w.B.Endpoint)
	if w.open(w.n1, w.B.Endpoint, w.B.Tenant) != 0 || w.open(w.n2, w.A.Endpoint, w.A.Tenant) != 1 {
		t.Fatal("the close ended the wrong alerts")
	}
	rows := w.rows()
	if _, ok := rows[[2]uuid.UUID{w.n1, w.B.Endpoint}]; ok || len(rows) != 2 {
		t.Fatalf("rows after the close: %v", rows)
	}

	// Cut again while the node still repeats its first seq: the cleared row opens again and alerts. Catches: ON CONFLICT DO NOTHING,
	// which would leave a standing cut with a cleared row and an alert that no pass can ever end.
	w.report(w.n1, w.B.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	if w.open(w.n1, w.B.Endpoint, w.B.Tenant) != 1 {
		t.Fatal("the cut that came back raised no alert")
	}
	if _, ok := w.rows()[[2]uuid.UUID{w.n1, w.B.Endpoint}]; !ok {
		t.Fatal("the cut that came back has no open row")
	}
}

func TestHubCutRowsSayHowQuietACutIsAndWhatIsGone(t *testing.T) {
	w := newCutWorld(t)
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	w.report(w.n1, w.B.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	w.report(w.n2, w.B.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	// A row of another section, whose item is no uuid: the list must not fail on it, nor show it. Catches: the cast on every row.
	if _, _, err := w.hub.HubQuarantineAdd(w.ctx, w.n1, 3, "7a1f0c5e9b2d4e6f8a0c1b3d5e7f9012345678901234567890123456789012ab", "hash_mismatch"); err != nil {
		t.Fatal(err)
	}
	w.exec(`UPDATE ctrlz.node_quarantine SET last_reported_at = now() - interval '3 hours' WHERE node_id = $1 AND item = replace($2::text, '-', '')`, w.n1, w.A.Endpoint)

	rows := w.rows()
	old, fresh := rows[[2]uuid.UUID{w.n1, w.A.Endpoint}], rows[[2]uuid.UUID{w.n1, w.B.Endpoint}]
	// Catches: the age read from reported_at, which a repeat does not move.
	if len(rows) != 3 || old.Quiet < 3*time.Hour || fresh.Quiet > time.Minute || old.Gone || fresh.Gone {
		t.Fatalf("rows: %+v", rows)
	}
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutSeen)
	if q := w.rows()[[2]uuid.UUID{w.n1, w.A.Endpoint}].Quiet; q > time.Minute {
		t.Fatalf("a repeat left the cut %s quiet", q)
	}

	// A deleted Endpoint and a revoked node are over, the rest is not. Catches: an inner join that drops the row of a deleted Endpoint,
	// whose alert would stay open for good.
	w.exec(`DELETE FROM ctrlz.endpoints WHERE id = $1`, w.A.Endpoint)
	w.exec(`UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, w.n2)
	rows = w.rows()
	if len(rows) != 3 || !rows[[2]uuid.UUID{w.n1, w.A.Endpoint}].Gone || !rows[[2]uuid.UUID{w.n2, w.B.Endpoint}].Gone || rows[[2]uuid.UUID{w.n1, w.B.Endpoint}].Gone {
		t.Fatalf("rows: %+v", rows)
	}
}

func TestRevokingANodeClosesItsCutAlertsAndNoOthers(t *testing.T) {
	w := newCutWorld(t)
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	w.report(w.n1, w.B.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	w.report(w.n2, w.B.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	admin := w.db.Store(w.ctx, t, store.RoleAdmin)
	closed := 0
	if err := admin.WithGlobal(w.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		closed, err = g.AlertsCloseForNode(w.n1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Catches: the alerts left to the key match (theirs is node:Endpoint, so none would close), and a close of every cut alert.
	if closed != 2 || w.open(w.n2, w.B.Endpoint, w.B.Tenant) != 1 || w.open(w.n1, w.A.Endpoint, w.A.Tenant) != 0 {
		t.Fatalf("closed %d", closed)
	}
}

func TestARolloutCountsOnlyTheCutsThatAreNewToIt(t *testing.T) {
	w := newCutWorld(t)
	admin := w.db.Store(w.ctx, t, store.RoleAdmin)
	count := func(node uuid.UUID) int {
		t.Helper()
		got := -1
		if err := admin.WithGlobal(w.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
			rows, err := g.NodeUpgradeRows()
			for _, r := range rows {
				if r.ID == node {
					got = r.OpenQuarantine
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	target := func(age string) {
		w.exec(`UPDATE ctrlz.nodes SET target_version = 5, target_set_at = now() - $2::interval WHERE id = $1`, w.n1, age)
	}
	// A cut from before the rollout, and a refused blob that a rollout does weigh.
	w.report(w.n1, w.A.Endpoint, 7, "hash_mismatch", store.HubCutOpened)
	w.exec(`UPDATE ctrlz.node_quarantine SET reported_at = now() - interval '1 hour' WHERE node_id = $1`, w.n1)
	if _, _, err := w.hub.HubQuarantineAdd(w.ctx, w.n1, 3, "ab", "hash_mismatch"); err != nil {
		t.Fatal(err)
	}
	// Catches: a standing cut counted with no rollout, so in the baseline, or stopping one for ever.
	if n := count(w.n1); n != 1 {
		t.Fatalf("with no target: %d, want the blob alone", n)
	}
	target("1 minute")
	if n := count(w.n1); n != 1 {
		t.Fatalf("after a raise: %d, want the older cut left out", n)
	}
	// The repeat of the old cut is not news. Catches: the count by last_reported_at.
	w.report(w.n1, w.A.Endpoint, 8, "hash_mismatch", store.HubCutSeen)
	if n := count(w.n1); n != 1 {
		t.Fatalf("after a repeat of the old cut: %d", n)
	}
	// A cut that begins under the new version stops the rollout; healed, it does not. Catches: cuts left out altogether.
	w.report(w.n1, w.B.Endpoint, 9, "hash_mismatch", store.HubCutOpened)
	if n := count(w.n1); n != 2 {
		t.Fatalf("a new cut under the target: %d, want 2", n)
	}
	// An old target: the count read before the next raise must not hold what that raise leaves out. Catches: the age bound left out.
	w.exec(`UPDATE ctrlz.node_quarantine SET reported_at = now() - interval '20 minutes' WHERE node_id = $1 AND section = 'policy_cut'`, w.n1)
	target("30 minutes")
	if n := count(w.n1); n != 1 {
		t.Fatalf("with a target of 30 minutes ago: %d, want the blob alone", n)
	}
	target("1 minute")
	w.exec(`UPDATE ctrlz.node_quarantine SET reported_at = now() WHERE node_id = $1 AND section = 'policy_cut'`, w.n1)
	if err := w.hub.HubCutClose(w.ctx, w.n1, w.B.Endpoint); err != nil {
		t.Fatal(err)
	}
	if err := w.hub.HubCutClose(w.ctx, w.n1, w.A.Endpoint); err != nil {
		t.Fatal(err)
	}
	if n := count(w.n1); n != 1 {
		t.Fatalf("after the cuts ended: %d", n)
	}
}

func TestOneNodeNamesSoManyCutEndpointsAndTellsTheRestAsOne(t *testing.T) {
	w := newCutWorld(t)
	const bound, over = store.CutAlertsPerNode, 5
	eps := w.endpoints(bound + over + 1)
	eps, later := eps[:bound+over], eps[bound+over]
	for _, e := range eps {
		w.report(w.n1, e.id, 7, "hash_mismatch", store.HubCutOpened)
	}
	// Catches: no bound (an alert for each), no shared alert (the rest untold), a shared alert for each cut over the bound.
	if w.openAlerts() != bound+1 || w.many(w.n1) != 1 {
		t.Fatalf("%d open alerts and %d shared, want %d and 1", w.openAlerts(), w.many(w.n1), bound+1)
	}
	for _, e := range eps[:bound] {
		if w.open(w.n1, e.id, e.tenant) != 1 {
			t.Fatal("a cut inside the bound is not named with its account")
		}
	}
	// Every cut has its row, so the age rule and a rollout see all of them. Catches: a row left out above the bound.
	if n := len(w.rows()); n != bound+over {
		t.Fatalf("%d open cut rows, want %d", n, bound+over)
	}
	if n := w.sweep(); n != 0 {
		t.Fatalf("%d alerts ended while every cut stands", n)
	}
	// The bound is of one node. Catches: one bound for the whole panel.
	w.report(w.n2, eps[0].id, 7, "hash_mismatch", store.HubCutOpened)
	if w.open(w.n2, eps[0].id, eps[0].tenant) != 1 {
		t.Fatal("the other node has no room of its own")
	}

	// An ack makes no room and stands. Catches: the bound counted over open alerts, which a repeat would fill anew, and the shared
	// alert raised again by each hourly repeat.
	w.ack(w.n1.String() + ":" + eps[0].id.String())
	w.ack(w.n1.String())
	w.report(w.n1, eps[bound].id, 7, "hash_mismatch", store.HubCutSeen)
	if w.open(w.n1, eps[bound].id, eps[bound].tenant) != 0 || w.many(w.n1) != 0 {
		t.Fatal("a repeat raised an alert over the bound")
	}
	// A new cut over the bound is news.
	w.report(w.n1, later.id, 7, "hash_mismatch", store.HubCutOpened)
	if w.many(w.n1) != 1 || w.open(w.n1, later.id, later.tenant) != 0 {
		t.Fatal("a new cut over the bound did not raise the shared alert")
	}

	// A named cut heals and the next repeat of an unnamed one takes its place, once. Catches: a cut left without an alert of its own
	// for good, which would go unseen when the named ones heal and the shared alert ends.
	w.end(w.n1, eps[1].id)
	w.report(w.n1, eps[bound].id, 7, "hash_mismatch", store.HubCutSeen)
	w.report(w.n1, eps[bound+1].id, 7, "hash_mismatch", store.HubCutSeen)
	if w.open(w.n1, eps[bound].id, eps[bound].tenant) != 1 || w.open(w.n1, eps[bound+1].id, eps[bound+1].tenant) != 0 {
		t.Fatal("the room of a healed cut was not given to one unnamed cut")
	}
	// The shared alert stands while one open cut has none of its own, and ends with the last. Catches: the shared alert ended when the
	// node is merely under the bound, and one that never ends.
	for _, e := range eps[bound+1:] {
		if w.many(w.n1) != 1 {
			t.Fatal("the shared alert ended while a cut has no alert of its own")
		}
		w.end(w.n1, e.id)
	}
	w.end(w.n1, later.id)
	if w.many(w.n1) != 0 || w.open(w.n1, eps[bound].id, eps[bound].tenant) != 1 {
		t.Fatal("the end of the cuts over the bound ended the wrong alerts")
	}
}

func TestRevokingANodeClosesItsSharedCutAlertToo(t *testing.T) {
	w := newCutWorld(t)
	for _, e := range w.endpoints(store.CutAlertsPerNode + 1) {
		w.report(w.n1, e.id, 7, "hash_mismatch", store.HubCutOpened)
	}
	admin := w.db.Store(w.ctx, t, store.RoleAdmin)
	closed := 0
	if err := admin.WithGlobal(w.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		closed, err = g.AlertsCloseForNode(w.n1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Catches: the shared kind left out of the kinds the route closes.
	if closed != store.CutAlertsPerNode+1 || w.openAlerts() != 0 {
		t.Fatalf("closed %d, %d still open", closed, w.openAlerts())
	}
}

// The log restart of a restore deletes every node_quarantine row and keeps the alerts the backup had (p7-admin-ops 9.8).
func TestACutAlertWhoseRowWasDeletedIsEnded(t *testing.T) {
	w := newCutWorld(t)
	for _, e := range w.endpoints(store.CutAlertsPerNode + 1) {
		w.report(w.n1, e.id, 7, "hash_mismatch", store.HubCutOpened)
	}
	w.exec(`DELETE FROM ctrlz.node_quarantine`)
	// Catches: alerts ended only along with a row, which would leave each of these open until an admin dismisses it.
	if n := w.sweep(); n != store.CutAlertsPerNode+1 || w.openAlerts() != 0 {
		t.Fatalf("ended %d, %d still open", n, w.openAlerts())
	}
}
