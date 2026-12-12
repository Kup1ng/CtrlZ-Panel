package catalogfx

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
)

// The part of load-fixture that needs no database: what a vectors fixture becomes. The database half is in internal/compiler/dbtest.

func TestParseBaseFixtureGivesEveryTable(t *testing.T) {
	data, err := os.ReadFile("../../shared/vectors/fixtures/base.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.key) != 16 || len(p.filters) != 4 {
		t.Fatalf("key %d bytes, %d filter tables", len(p.key), len(p.filters))
	}
	// Ascending by (filter, mode).
	for i := 1; i < len(p.filters); i++ {
		a, b := p.filters[i-1], p.filters[i]
		if a.filter > b.filter || (a.filter == b.filter && a.mode >= b.mode) {
			t.Fatalf("filter tables out of order at %d", i)
		}
	}
	if len(p.service) != 5 || len(p.cats) != 3 || len(p.noRedir) != 0 {
		t.Fatalf("%d service, %d category, %d never-proxied entries", len(p.service), len(p.cats), len(p.noRedir))
	}
	var wires = map[uint32]int{}
	for _, e := range p.service {
		wires[e.Wire]++
	}
	if wires[10] != 2 || wires[20] != 1 || wires[5] != 1 || wires[30] != 1 {
		t.Fatalf("service wire ids %v", wires)
	}
	if p.cats[1].SvcCat != 105 || p.cats[0].Mask != 1 {
		t.Fatalf("category entry %+v", p.cats[1])
	}
	if len(p.safe) != 1 || p.safe[0] != [2]string{"www.google.com", "forcesafesearch.google.com"} || len(p.youtube) != 1 {
		t.Fatalf("rewrites %v %v", p.safe, p.youtube)
	}
	// What it builds, the node opens.
	for _, k := range []gtable.Kind{gtable.KindService, gtable.KindCategory} {
		es := p.service
		if k == gtable.KindCategory {
			es = p.cats
		}
		b, err := (&gtable.Builder{Kind: k, CatalogVersion: 3, Key: [16]byte(p.key), Entries: es}).Build()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := gtable.Open(b); err != nil {
			t.Fatalf("kind %d does not open: %v", k, err)
		}
	}
}

func TestParseTheIranianFixtureHasANeverProxiedList(t *testing.T) {
	data, err := os.ReadFile("../../shared/vectors/fixtures/iranian.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.noRedir) != 3 {
		t.Fatalf("%d never-proxied entries", len(p.noRedir))
	}
	hosts := 0
	for _, e := range p.noRedir {
		if e.Exact {
			hosts++
		}
	}
	if hosts != 1 {
		t.Fatalf("%d host-only entries, want the one the fixture marks with host:", hosts)
	}
	b, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: 1, Key: [16]byte(p.key), Entries: p.noRedir}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtable.Open(b); err != nil {
		t.Fatalf("the never-proxied table does not open: %v", err)
	}
}

func TestParseRefusesWhatIsNotAFixture(t *testing.T) {
	// The key is made here, so that no key-shaped literal sits in the file.
	key := hex.EncodeToString(bytes.Repeat([]byte{7}, 16))
	long := strings.Repeat("a", 64) + ".example" // a label over 63 bytes
	for name, in := range map[string]string{
		"not json":     "x",
		"short key":    `{"catalog":{"key_hex":"00ff"}}`,
		"bad domain":   `{"catalog":{"key_hex":"` + key + `","filters":[{"id":1,"mode":1,"domains":["suffix:` + long + `"]}]}}`,
		"bad no-redir": `{"catalog":{"key_hex":"` + key + `","no_redirect":["host:` + long + `"]}}`,
	} {
		if _, err := parse([]byte(in)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
