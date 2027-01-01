package hubctl_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// storedRow builds, from one case of the certcheck vectors, the row as a panel before the chain fix stored it (the upload's
// own order), with the key sealed for the hub. want is the chain the hub must send for it.
func storedRow(t *testing.T, name string) (row store.HubWildcardRow, roots *x509.CertPool, hubKey secret.Bytes, zone, want string, at time.Time) {
	t.Helper()
	raw, err := os.ReadFile("../../certcheck/testdata/zone-chain.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now          time.Time         `json:"now"`
		Zone         string            `json:"zone"`
		LeafSeed     string            `json:"leaf_scalar_is_sha256_of"`
		Certificates map[string]string `json:"certificates"`
		Cases        []struct {
			Name    string   `json:"name"`
			Trusted []string `json:"trusted"`
			Upload  []string `json:"upload"`
			Chain   []string `json:"chain"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	join := func(names []string) string {
		var b strings.Builder
		for _, n := range names {
			b.WriteString(v.Certificates[n])
		}
		return b.String()
	}
	d := sha256.Sum256([]byte(v.LeafSeed))
	leafKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		if c.Name != name {
			continue
		}
		roots = x509.NewCertPool()
		for _, a := range c.Trusted {
			roots.AppendCertsFromPEM([]byte(v.Certificates[a]))
		}
		priv, pub := newIntake(t)
		f := wildFixture{intake: pub}
		row = store.HubWildcardRow{ID: uuid.New(), ChainPEM: join(c.Upload), SealedKey: f.seal(t, leafKey, intakeseal.Wildcard)}
		return row, roots, secret.NewBytes(priv), v.Zone, join(c.Chain), v.Now
	}
	t.Fatalf("no case %q", name)
	return
}

// Finding node-keys-1: a row stored in the upload's order is sent to the nodes put right, with no new upload. Fails if the hub
// sends the row's own bytes, or if Check writes the chain in the upload's order.
func TestARowStoredInAWrongOrderIsSentAsTheNodeTakesIt(t *testing.T) {
	row, roots, hubKey, zone, want, at := storedRow(t, "intermediates swapped")
	if row.ChainPEM == want {
		t.Fatal("the fixture is already in order")
	}
	u := hubctl.NewUploadedWildcards(&wildRows{rows: []store.HubWildcardRow{row}}, hubKey, func() time.Time { return at }).WithRoots(roots)
	chain, key, _, found, err := u.Covering(context.Background(), zone)
	if err != nil || !found || len(key) == 0 {
		t.Fatalf("found %v, %v", found, err)
	}
	if string(chain) != want {
		t.Fatalf("sent %d certificates in another order or number than the node takes", strings.Count(string(chain), "BEGIN CERTIFICATE"))
	}
}

// A stored row whose names a node refuses is not served, and says so by name: it covers the zone, so silence would leave the
// admin with a certificate that looks right and does nothing. Fails if refuse() has no case for it.
func TestARowWithNamesANodeRefusesRaisesCertRowRefused(t *testing.T) {
	row, roots, hubKey, zone, _, at := storedRow(t, "a name of the leaf repeated")
	al := &alertLog{}
	u := hubctl.NewUploadedWildcards(&wildRows{rows: []store.HubWildcardRow{row}}, hubKey, func() time.Time { return at }).WithRoots(roots).WithAlerts(al)
	if _, _, _, found, err := u.Covering(context.Background(), zone); err != nil || found {
		t.Fatalf("found %v, %v", found, err)
	}
	i := slices.Index(al.kind, store.HubAlertCertRowRefused)
	if i < 0 || al.rows[i]["reason"] != "names_not_exact" {
		t.Fatalf("alerts %v %v", al.kind, al.rows)
	}
}
