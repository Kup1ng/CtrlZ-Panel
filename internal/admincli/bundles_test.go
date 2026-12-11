package admincli_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// bundleRowJSON is the contract with install step 6 (hostops.BundleRow): these four names and nothing renamed.
type bundleRowJSON struct {
	Kind      string `json:"kind"`
	Version   int64  `json:"version"`
	State     string `json:"state"`
	ErrorCode string `json:"error_code"`
}

func TestBundlesListsEveryKindAsJSONForInstallStep6(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `DELETE FROM ctrlz.bundles`)
	if code := r.run("bundles", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	// An empty store is `[]` and not `null`: step 6 decodes it as "nothing held".
	if got := strings.TrimSpace(r.out.String()); got != "[]" {
		t.Fatalf("empty store printed %q, want []", got)
	}
	sum := bytes.Repeat([]byte{7}, 32)
	r.env.Exec(r.t, `INSERT INTO ctrlz.bundles (kind, version, sha256, manifest_sha256, store_ref, state) VALUES ('node', 5, $1, $1, 'a', 'active'), ('filters', 3, $1, $1, 'b', 'staged')`, sum)
	r.env.Exec(r.t, `INSERT INTO ctrlz.bundles (kind, version, sha256, manifest_sha256, store_ref, state, error_code) VALUES ('geoip', 9, $1, $1, 'c', 'failed', 'bundle_expired')`, sum)
	if code := r.run("bundles", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	var rows []bundleRowJSON
	if err := json.Unmarshal(r.out.Bytes(), &rows); err != nil {
		t.Fatalf("not JSON: %v: %s", err, r.out.String())
	}
	got := map[string]bundleRowJSON{}
	for _, row := range rows {
		got[row.Kind] = row
	}
	if len(rows) != 3 || got["node"].State != "active" || got["node"].Version != 5 || got["filters"].State != "staged" || got["geoip"].ErrorCode != "bundle_expired" {
		t.Fatalf("rows %+v", rows)
	}
	if code := r.run("bundles", "--kind", "node"); code != 0 || !strings.Contains(r.out.String(), "node") || strings.Contains(r.out.String(), "filters") {
		t.Fatalf("--kind node: exit %d, %q", code, r.out.String())
	}
	if code := r.run("bundles", "--kind", "../x"); code != 2 {
		t.Fatalf("an unknown kind: exit %d, want a usage error", code)
	}
}

func TestACMEListsAccountsWithoutAnySealedValue(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `INSERT INTO ctrlz.acme_accounts (ca, key_ct, eab_kid, eab_hmac_ct, kid_url, state) VALUES ('zerossl', $1, 'eab-id-1234', $2, 'https://ca.example/acct/1', 'ready')
ON CONFLICT (ca) DO UPDATE SET key_ct = EXCLUDED.key_ct, eab_kid = EXCLUDED.eab_kid, eab_hmac_ct = EXCLUDED.eab_hmac_ct, kid_url = EXCLUDED.kid_url, state = EXCLUDED.state`,
		[]byte("sealed-account-key-marker"), []byte("sealed-eab-hmac-marker"))
	if code := r.run("acme", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	out := r.out.String()
	for _, secret := range []string{"sealed-account-key-marker", "sealed-eab-hmac-marker", "eab-id-1234"} {
		if strings.Contains(out, secret) || strings.Contains(r.errb.String(), secret) {
			t.Fatalf("the listing carries %q", secret)
		}
	}
	var rows []struct {
		CA     string `json:"ca"`
		State  string `json:"state"`
		HasEAB bool   `json:"has_eab"`
	}
	if err := json.Unmarshal(r.out.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range rows {
		if a.CA == "zerossl" {
			found = true
			if a.State != "ready" || !a.HasEAB {
				t.Errorf("zerossl row %+v", a)
			}
		}
	}
	if !found {
		t.Fatalf("zerossl is missing from %s", out)
	}
}
