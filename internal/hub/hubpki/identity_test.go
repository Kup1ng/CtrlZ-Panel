package hubpki

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A new set is one the hub loads, with nothing of an earlier set in it (p7-admin-ops 9.4). Mutations: one key used for two roles; a
// node CA that may not sign certificates or does not carry its key; the pin of a key other than hub_tls_key; a fixed or short block
// page root key; a private key field that prints.
func TestNewTrustKeys(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sets := [2]TrustKeys{}
	for i := range sets {
		k, err := NewTrustKeys(rand.Reader, now)
		if err != nil {
			t.Fatal(err)
		}
		sets[i] = k
	}
	seen := map[string]string{}
	for i, k := range sets {
		ca, err := LoadNodeCA(k.NodeCAKey.Reveal(), k.NodeCAPEM, now)
		if err != nil {
			t.Fatalf("the hub cannot load the node CA: %v", err)
		}
		c := ca.Cert()
		if c.Subject.CommonName != "Ctrl Z node CA" || !c.MaxPathLenZero || c.NotAfter.Sub(now) != NodeCALife {
			t.Errorf("node CA %q, path length zero %v, ends %v", c.Subject.CommonName, c.MaxPathLenZero, c.NotAfter)
		}
		hubKey, err := ParseKey(k.HubTLSKey.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		pin, err := SPKISHA256(&hubKey.PublicKey)
		if err != nil || !bytes.Equal(pin, k.HubPin) {
			t.Errorf("the pin is not of hub_tls_key: %v", err)
		}
		zoneKey, err := ParseKey(k.ZoneCAKey.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		zonePin, err := SPKISHA256(&zoneKey.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		for role, v := range map[string][]byte{"node CA": CertSPKISHA256(c), "hub": pin, "zone CA": zonePin, "block": k.BlockRoot.Reveal()} {
			name := fmt.Sprintf("%s of set %d", role, i)
			if other, ok := seen[string(v)]; ok {
				t.Errorf("%s is %s", name, other)
			}
			seen[string(v)] = name
		}
		if len(k.BlockRoot.Reveal()) != 32 {
			t.Errorf("block page root key of %d bytes", len(k.BlockRoot.Reveal()))
		}
		if s := fmt.Sprintf("%s %v", k, k); strings.Contains(s, "PRIVATE") {
			t.Errorf("printing the set shows a private key")
		}
	}
	if _, err := LoadNodeCA(sets[0].NodeCAKey.Reveal(), sets[1].NodeCAPEM, now); err == nil {
		t.Error("a certificate of another set loads with this key")
	}
}
