package analytics

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/identity"
)

// The default client's hash is written out in this package; it must be the shared one.
func TestDefaultClientHashIsTheSharedOne(t *testing.T) {
	if got := uuid.UUID(identity.ClientHash(defaultLabel)); got != defaultClientHash() {
		t.Fatalf("defaultClientHash is %v, identity.ClientHash(%q) is %v", defaultClientHash(), defaultLabel, got)
	}
}

// The group Security is Malware, Phishing and New Domains of the catalog seed, by wire id, and the SQL list says the same.
func TestSecurityCategoriesAreTheSeedsWireIDs(t *testing.T) {
	raw, err := os.ReadFile("../../migrations/seed/catalog_filter.json")
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		Columns []string `json:"columns"`
		Rows    [][]any  `json:"rows"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	var id, wire int
	for i, c := range seed.Columns {
		switch c {
		case "id":
			id = i
		case "wire_id":
			wire = i
		}
	}
	got := map[string]uint16{}
	for _, r := range seed.Rows {
		got[r[id].(string)] = uint16(r[wire].(float64))
	}
	for name, want := range map[string]uint16{"malware": CatMalware, "phishing": CatPhishing, "new-domains": CatNewDomains} {
		if got[name] != want {
			t.Errorf("%s has wire id %d in the seed, the reader says %d", name, got[name], want)
		}
	}
	if want := fmt.Sprintf("%d, %d, %d", CatMalware, CatNewDomains, CatPhishing); !strings.Contains(securityCats, fmt.Sprint(CatMalware)) || securityCats != want {
		t.Errorf("securityCats %q, want %q", securityCats, want)
	}
}
