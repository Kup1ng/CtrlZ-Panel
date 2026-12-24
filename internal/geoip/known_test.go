package geoip

import (
	"net/netip"
	"slices"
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

// 10.1: nineteen addresses, ten of them Iranian, and the two bounds. They are pinned here so that trimming the list or widening a
// bound cannot weaken the rule unseen. Catches: the anycast IPv6 witness back, a list cut down, a bound raised.
func TestKnownListIsNineteenAddressesTenIranian(t *testing.T) {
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
	if len(list) != 19 || ir != 10 || seen[netip.MustParseAddr("2001:4860:4860::8888")] {
		t.Fatalf("%d addresses, %d Iranian", len(list), ir)
	}
	if maxWrongIR != 1 || maxWrongOther != 2 {
		t.Fatalf("bounds %d and %d", maxWrongIR, maxWrongOther)
	}
	list[0].Country = "XX"
	if Known()[0].Country == "XX" {
		t.Error("Known hands out the list itself")
	}
}

// knownFile is a Country file that answers the list, but for the addresses given another country or left out.
func knownFile(t *testing.T, override map[netip.Addr]string, skip map[netip.Addr]bool) *maxminddb.Reader {
	t.Helper()
	return openBytes(t, dbSpec{typ: "DBIP-Country-Lite", nets: knownNets(override, skip)}.bytes(t))
}

func TestCheckKnownAcceptsAFileThatHoldsTheList(t *testing.T) {
	wrong, err := CheckKnown(knownFile(t, nil, nil))
	if err != nil || len(wrong) != 0 {
		t.Fatal(wrong, err)
	}
}

// ofGroup is the addresses of the list that are, or are not, Iranian.
func ofGroup(iranian bool) []netip.Addr {
	var out []netip.Addr
	for _, k := range Known() {
		if (k.Country == "IR") == iranian {
			out = append(out, k.Addr)
		}
	}
	return out
}

// Both edges of both bounds, the two groups apart, and every mismatch told whether the file passes or not. Catches: a rule of one
// total (two lost Iranian ones would pass), a bound off by one, a missing address not counted, and a passing file that hides what
// it got wrong.
func TestCheckKnownBounds(t *testing.T) {
	irans, others := ofGroup(true), ofGroup(false)
	for _, c := range []struct {
		ir, other int
		refused   bool
	}{{1, 0, false}, {2, 0, true}, {0, 2, false}, {0, 3, true}, {1, 2, false}, {2, 2, true}, {1, 3, true}} {
		moved, left := map[netip.Addr]string{}, map[netip.Addr]bool{}
		// The last ones of each group, so that a rule that stops early does not see them; half moved and half missing.
		for i, a := range append(slices.Clone(irans[len(irans)-c.ir:]), others[len(others)-c.other:]...) {
			if i%2 == 0 {
				moved[a] = "ZZ"
			} else {
				left[a] = true
			}
		}
		wrong, err := CheckKnown(knownFile(t, moved, left))
		if (err != nil) != c.refused {
			t.Errorf("%d Iranian and %d others wrong: %v", c.ir, c.other, err)
		}
		if c.refused {
			wantReason(t, err, ReasonKnown)
		}
		if len(wrong) != c.ir+c.other {
			t.Errorf("%d and %d: told %v", c.ir, c.other, wrong)
		}
		for _, m := range wrong {
			if got, want := m.Got, moved[m.Addr]; got != want || m.Want == got {
				t.Errorf("%v", m)
			}
		}
	}
}

// The protection still holds against the files it is for: countries swapped, every address given one country, and a tree that
// answers at random. Catches: tolerances that add up to accepting a broken file.
func TestCheckKnownRefusesASwappedOrScrambledFile(t *testing.T) {
	swapped, allIR, allUS, scrambled := map[netip.Addr]string{}, map[netip.Addr]string{}, map[netip.Addr]string{}, map[netip.Addr]string{}
	codes := []string{"IR", "US", "DE", "CN", "BR"}
	for i, k := range Known() {
		swapped[k.Addr] = "IR"
		if k.Country == "IR" {
			swapped[k.Addr] = "US"
		}
		allIR[k.Addr], allUS[k.Addr] = "IR", "US"
		scrambled[k.Addr] = codes[(i*7+3)%len(codes)]
	}
	for name, file := range map[string]map[netip.Addr]string{"swapped": swapped, "all Iran": allIR, "all one other": allUS, "scrambled": scrambled} {
		_, err := CheckKnown(knownFile(t, file, nil))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		wantReason(t, err, ReasonKnown)
	}
}

// A City file has no country at the place a Country file has it, so it cannot pass for one.
func TestCheckKnownRefusesAFileOfAnotherShapeAndNil(t *testing.T) {
	var nets []netRec
	for _, k := range Known() {
		nets = append(nets, netRec{netip.PrefixFrom(k.Addr, k.Addr.BitLen()).String(), mmdbtype.Map{"city": mmdbtype.Map{}}})
	}
	b := dbSpec{typ: "DBIP-Country-Lite", nets: nets}.bytes(t)
	_, err := CheckKnown(openBytes(t, b))
	wantReason(t, err, ReasonKnown)
	_, err = CheckKnown(nil)
	wantReason(t, err, ReasonOpen)
}

func TestKnownReasonsAreInTheClosedSet(t *testing.T) {
	for _, r := range []Reason{ReasonKnown, ReasonCoverage, ReasonRange} {
		if !r.Valid() || strings.TrimSpace(string(r)) != string(r) {
			t.Errorf("%q is not a valid reason", r)
		}
	}
}
