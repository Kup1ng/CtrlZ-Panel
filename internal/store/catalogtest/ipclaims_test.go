package catalogtest_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// proofCode is what the hub derives for a ProofObservation (contract 3.5): the
// first 10 characters of lowercase base32 of HMAC-SHA256(proof_key,
// "ctrlz-proof-v1\0" label "\0" source IP text). It mirrors identity.ProofCode
// in the shared module, which the Panel module does not import yet (the hub is
// a stub until P4); TestProofCodeMatchesTheSharedVector pins the two together
// with the committed vector.
func proofCode(key, label, ip string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte("ctrlz-proof-v1\x00" + label + "\x00" + ip))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m.Sum(nil)))[:10]
}

func TestProofCodeMatchesTheSharedVector(t *testing.T) {
	// shared/vectors/hash.json, "hash-proof".
	if got := proofCode("key", "lbl", "192.0.2.1"); got != "sjgr3tvr53" {
		t.Fatalf("the test copy of the proof code derivation drifted from the contract: %s", got)
	}
}

// testProofKey stands in for the hub's proof_key (a Docker secret in the real
// stack). It is a test constant, not a secret.
const testProofKey = "lab-proof-key"

// claimLab is the shared set-up of the claim tests: the real store API as the
// tenant role, the real hub role writing the evidence the way a
// ProofObservation will, and a superuser session standing in for what an admin
// does (approving a claim) or for moving time.
type claimLab struct {
	t      *testing.T
	h      *harness
	tenant *store.Store
	worker *store.Store
	hub    *store.Store
	A, B   catalogtest.SeedIDs
}

func newClaimLab(t *testing.T) *claimLab {
	h := newHarness(t, testpg.Need(t, cluster))
	return &claimLab{
		t: t, h: h, A: h.A, B: h.B,
		tenant: h.db.Store(h.ctx, t, store.RoleTenant),
		worker: h.db.Store(h.ctx, t, store.RoleWorker),
		hub:    h.db.Store(h.ctx, t, store.RoleHub),
	}
}

func (l *claimLab) release(who catalogtest.SeedIDs, claim uuid.UUID) string {
	l.t.Helper()
	var out string
	if err := l.tenant.WithTenant(l.h.ctx, who.Tenant, store.TxOpts{}, func(tx store.Tx) (err error) {
		out, err = tx.IPClaimRelease(claim)
		return err
	}); err != nil {
		l.t.Fatalf("release: %v", err)
	}
	return out
}

func (l *claimLab) state(claim uuid.UUID) (st string, displaced, proven bool) {
	l.t.Helper()
	if err := l.h.super.QueryRow(l.h.ctx, "SELECT state, displaced_at IS NOT NULL, proven_at IS NOT NULL FROM ctrlz.ip_claims WHERE id = $1", claim).Scan(&st, &displaced, &proven); err != nil {
		l.t.Fatalf("state of %s: %v", claim, err)
	}
	return
}

// method is the recorded proof method of a claim, "" when none.
func (l *claimLab) method(claim uuid.UUID) string {
	l.t.Helper()
	var p *string
	if err := l.h.super.QueryRow(l.h.ctx, "SELECT proof_method FROM ctrlz.ip_claims WHERE id = $1", claim).Scan(&p); err != nil {
		l.t.Fatal(err)
	}
	if p == nil {
		return ""
	}
	return *p
}

func (l *claimLab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.h.super.Exec(l.h.ctx, sql, args...); err != nil {
		l.t.Fatalf("%s: %v", sql, err)
	}
}

// hubSees plays the hub receiving a ProofObservation for a label: it finds the
// tenant of the label (the hub_label policy), then writes the evidence inside
// that tenant's transaction, as ctrlz_hub. It returns the TXT code the node
// answered with, which the hub derived from proof_key. The WHERE clause is the
// write-once rule the hub code will keep: an observed, consumed or expired
// challenge is not written again.
func (l *claimLab) hubSees(label, ip, protocol string) (code string) {
	return l.hubSeesRID(label, ip, protocol, nil)
}

// hubSeesRID is hubSees with the identity the query arrived on: the RIDHash of a resolver id for an encrypted
// protocol (P3 2.2 item 10), nil for udp and tcp.
func (l *claimLab) hubSeesRID(label, ip, protocol string, rid []byte) (code string) {
	l.t.Helper()
	ctx := l.h.ctx
	var tenant uuid.UUID
	if err := l.hub.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(tx store.GlobalTx) error {
		return tx.DB().QueryRow(tx.Context(), "SELECT tenant_id FROM ctrlz.ip_proof_challenges WHERE label = $1", label).Scan(&tenant)
	}); err != nil {
		l.t.Fatalf("hub: find label: %v", err)
	}
	code = proofCode(testProofKey, label, ip)
	sum := sha256.Sum256([]byte(code))
	var n int64
	if err := l.hub.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		tag, err := tx.DB().Exec(tx.Context(), `UPDATE ctrlz.ip_proof_challenges
SET observed_at = now(), observed_ip = $2, observed_protocol = $3, txt_code_hash = $4, observed_rid_hash = $5
WHERE label = $1 AND observed_at IS NULL AND consumed_at IS NULL AND expires_at > now()`, label, ip, protocol, sum[:], rid)
		n = tag.RowsAffected()
		return err
	}); err != nil {
		l.t.Fatalf("hub: record observation: %v", err)
	}
	if n != 1 {
		l.t.Fatalf("hub: the observation of %s changed %d rows", label, n)
	}
	return code
}

// age moves the unconsumed evidence of a claim into the past, as time passing
// would: observed observedAgo ago, expiring expiresIn from now (negative:
// already gone). Only a superuser can do this, which is the point of the grants.
func (l *claimLab) age(claim uuid.UUID, observedAgo, expiresIn time.Duration) {
	l.t.Helper()
	l.exec(`UPDATE ctrlz.ip_proof_challenges
SET observed_at = now() - $2::interval, expires_at = now() + $3::interval
WHERE claim_id = $1 AND observed_at IS NOT NULL AND consumed_at IS NULL`,
		claim, fmt.Sprintf("%d seconds", int(observedAgo.Seconds())), fmt.Sprintf("%d seconds", int(expiresIn.Seconds())))
}

func (l *claimLab) approve(claim uuid.UUID) {
	l.exec("UPDATE ctrlz.ip_claims SET approved_by_admin = true WHERE id = $1", claim)
}

func (l *claimLab) want(what, got, expect string) {
	l.t.Helper()
	if got != expect {
		l.t.Errorf("%s: got %q, want %q", what, got, expect)
	}
}

func (l *claimLab) wantState(what string, claim uuid.UUID, want string) {
	l.t.Helper()
	if st, _, _ := l.state(claim); st != want {
		l.t.Errorf("%s: claim is %s, want %s", what, st, want)
	}
}

// workerSets runs a statement as the worker for a tenant, the way the grace
// sweep does. The statement takes the claim id as $1.
func (l *claimLab) workerSets(who catalogtest.SeedIDs, claim uuid.UUID, sql string) {
	l.t.Helper()
	if err := l.worker.WithTenant(l.h.ctx, who.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, err := tx.DB().Exec(tx.Context(), sql, claim)
		return err
	}); err != nil {
		l.t.Fatalf("worker transition: %v", err)
	}
}

// unconsumed counts the challenges of a claim that could still be spent: not
// consumed, observed from inside the claim, not expired.
func (l *claimLab) unconsumed(claim uuid.UUID) int {
	l.t.Helper()
	var n int
	if err := l.h.super.QueryRow(l.h.ctx, `SELECT count(*) FROM ctrlz.ip_proof_challenges ch
WHERE ch.claim_id = $1 AND ch.consumed_at IS NULL AND ch.observed_at IS NOT NULL AND ch.expires_at > now()
  AND ch.observed_ip <<= (SELECT c.cidr FROM ctrlz.ip_claims c WHERE c.id = $1)`, claim).Scan(&n); err != nil {
		l.t.Fatal(err)
	}
	return n
}
