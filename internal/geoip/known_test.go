package geoip

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"
	"github.com/oschwald/maxminddb-golang/v2"
)

// knownNets is a Country file's networks that give every known address its country, one /32 or /128 each.
func knownNets(override map[netip.Addr]string, skip map[netip.Addr]bool) []netRec {
	var out []netRec
	for _, k := range Known() {
		if skip[k.Addr] {
			continue
		}
		code := k.Country
		if o, ok := override[k.Addr]; ok {
			code = o
		}
		out = append(out, netRec{netip.PrefixFrom(k.Addr, k.Addr.BitLen()).String(), countryRec(code)})
	}
	return out
}

func openBytes(t *testing.T, b []byte) *maxminddb.Reader {
	t.Helper()
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// 10.1: twenty addresses, ten of them Iranian. The count is pinned here so that trimming the list cannot weaken the rule unseen.
func TestKnownListIsTwentyAddressesTenIranian(t *testing.T) {
	list := Known()
	ir := 0
	seen := map[netip.Addr]bool{}
	for _, k := range list {
		if seen[k.Addr] {
			t.Errorf("%s is listed twice", k.Addr)
		}
		seen[k.Addr] = true
		if !capitalCode(k.Country) {
			t.Errorf("%s has the code %q", k.Addr, k.Country)
		}
		if k.Country == "IR" {
			ir++
		}
	}
	if len(list) != 20 || ir != 10 {
		t.Fatalf("%d addresses, %d Iranian", len(list), ir)
	}
	list[0].Country = "XX"
	if Known()[0].Country == "XX" {
		t.Error("Known hands out the list itself")
	}
}

func TestCheckKnownAcceptsAFileThatHoldsTheList(t *testing.T) {
	b := dbSpec{typ: "DBIP-Country-Lite", nets: knownNets(nil, nil)}.bytes(t)
	if err := CheckKnown(openBytes(t, b)); err != nil {
		t.Fatal(err)
	}
}

// Each of the twenty is judged: moving any one to another country, or leaving it out, is a refusal. A rule that stopped at ten, or that
// judged only the Iranian ones, would let one of these through.
func TestCheckKnownRefusesAnyOneWrongOrMissingAddress(t *testing.T) {
	for _, k := range Known() {
		wrong := "ZZ"
		if k.Country == "ZZ" {
			wrong = "YY"
		}
		t.Run("wrong "+k.Addr.String(), func(t *testing.T) {
			b := dbSpec{typ: "DBIP-Country-Lite", nets: knownNets(map[netip.Addr]string{k.Addr: wrong}, nil)}.bytes(t)
			wantReason(t, CheckKnown(openBytes(t, b)), ReasonKnown)
		})
		t.Run("missing "+k.Addr.String(), func(t *testing.T) {
			b := dbSpec{typ: "DBIP-Country-Lite", nets: knownNets(nil, map[netip.Addr]bool{k.Addr: true})}.bytes(t)
			wantReason(t, CheckKnown(openBytes(t, b)), ReasonKnown)
		})
	}
}

// A City file has no country at the place a Country file has it, so it cannot pass for one.
func TestCheckKnownRefusesAFileOfAnotherShapeAndNil(t *testing.T) {
	var nets []netRec
	for _, k := range Known() {
		nets = append(nets, netRec{netip.PrefixFrom(k.Addr, k.Addr.BitLen()).String(), mmdbtype.Map{"city": mmdbtype.Map{}}})
	}
	b := dbSpec{typ: "DBIP-Country-Lite", nets: nets}.bytes(t)
	wantReason(t, CheckKnown(openBytes(t, b)), ReasonKnown)
	wantReason(t, CheckKnown(nil), ReasonOpen)
}

func TestKnownReasonsAreInTheClosedSet(t *testing.T) {
	for _, r := range []Reason{ReasonKnown, ReasonCoverage, ReasonRange} {
		if !r.Valid() || strings.TrimSpace(string(r)) != string(r) {
			t.Errorf("%q is not a valid reason", r)
		}
	}
}
