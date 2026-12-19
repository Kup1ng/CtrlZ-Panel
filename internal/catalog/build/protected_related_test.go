package build

import (
	"context"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// The protected name of these tests is two labels under a registrable one, so that "under" and "above" are each a different name from "equal", and so
// that a rule that compared only the registrable domain would pass the existing one-label tests and fail here.
const (
	protEqual = "pay.shop.example"
	protUnder = "x.pay.shop.example"
	protAbove = "shop.example"
)

// protectedLists returns the effective protected set for a name that comes from the admin (ApplyOverrides with ProtectedAdd) or from the base file.
func protectedSource(t *testing.T, from string) (*base.Base, *check.Set) {
	t.Helper()
	files := baseFiles()
	var over Overrides
	switch from {
	case "admin":
		over.ProtectedAdd = []string{protEqual}
	case "base":
		files[base.FileProtected] = []byte("shaparak.ir\nbank.example\n" + protEqual + "\n")
	case "none":
	default:
		t.Fatalf("unknown origin %q", from)
	}
	b, err := base.Parse(files)
	if err != nil {
		t.Fatal(err)
	}
	return b, ApplyOverrides(b, over).Protected
}

// tableHolds opens the table of a mode as a node does and asks for one entry by its kind.
func tableHolds(t *testing.T, st *MemTables, out *FiltersOutput, mode source.ModeKey, key []byte, name string, exact bool) bool {
	t.Helper()
	var k [16]byte
	copy(k[:], key)
	for _, m := range out.Tables {
		if m.Key != mode {
			continue
		}
		data, err := st.Open(m.Hash)
		if err != nil {
			t.Fatal(err)
		}
		tab, err := gtable.Open(data)
		if err != nil {
			t.Fatal(err)
		}
		n, err := names.ParseUser(name)
		if err != nil {
			t.Fatal(err)
		}
		h := names.Hash64(k, n.Wire())
		if exact {
			return tab.Contains(names.ExactKey(h))
		}
		return tab.Contains(names.SuffixKey(h))
	}
	t.Fatalf("no table for %s", mode)
	return false
}

// T-157 (b), spec 9.2 and 17.4: in every filter table an entry equal to, under or above a protected name is dropped and counted `protected`. Three
// sources of three kinds carry the same three names: a hosts source (exact entries, crypto), a geosite cut (suffix entries, games) and New Domains. The
// protected name comes once from the admin's ProtectedAdd and once from the base file. A change of dropOf from Related to Covers lets the ABOVE entry in
// (shop.example would then match the protected name's parent); to HasBelow it lets the UNDER entry in; each fails the counts below. The control entry
// that no rule touches must stay, so a build that drops everything does not pass, and the run with no protected name shows the three entries survive
// without it, so the drops are the protected rule's.
func TestEveryFilterDropsAProtectedNameItsParentAndItsChild(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	key := []byte{1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for _, from := range []string{"admin", "base", "none"} {
		t.Run(from, func(t *testing.T) {
			b, prot := protectedSource(t, from)
			want := 3
			if from == "none" {
				want = 0
			}
			st := &MemTables{}
			revs := &MemRevisions{Sources: map[string]MemSource{
				"nocoin": {Files: [][]byte{gz(t, "0.0.0.0 "+protEqual+"\n0.0.0.0 "+protUnder+"\n0.0.0.0 "+protAbove+"\n0.0.0.0 keep.example\n")}},
				"geosite/category-games": {Files: [][]byte{gz(t, export(map[string][]string{
					"category-games": {"domain:" + protEqual, "domain:" + protUnder, "domain:" + protAbove, "domain:keep.example"}}))}},
				"hagezi-nrd": {Modified: now.Add(-24 * 3600e9), Files: [][]byte{nrd(t, protEqual, protUnder, protAbove, "keep.example"), nrd(t), nrd(t), nrd(t)}},
			}}
			out, err := BuildFilters(context.Background(), FilterInput{Reg: reg, Revs: revs, Base: b, Store: st, Version: 7, Key: key, Now: now, Protected: prot})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				mode  source.ModeKey
				exact bool
			}{{"crypto/standard", true}, {"games/standard", false}, {"new-domains/last_week", false}} {
				rep := out.Report[c.mode]
				if rep.Before != 4 || rep.Drops.Total("protected") != want || rep.After != 4-want {
					t.Errorf("%s: before %d after %d protected drops %d, want 4/%d/%d (%+v)", c.mode, rep.Before, rep.After, rep.Drops.Total("protected"), 4-want, want, rep.Drops)
				}
				if !tableHolds(t, st, out, c.mode, key, "keep.example", c.exact) {
					t.Errorf("%s: the control entry is not in the table", c.mode)
				}
				for _, n := range []string{protEqual, protUnder, protAbove} {
					if held := tableHolds(t, st, out, c.mode, key, n, c.exact); held != (from == "none") {
						t.Errorf("%s: %s in the table = %v with protected from %s", c.mode, n, held, from)
					}
				}
			}
		})
	}
}

// T-157 (b), the services path: a service rule equal to, under or above a protected name is dropped and counted `protected` (8.2 item 3, 17.4), whether
// the name is the admin's or the base's. The one-label case of TestServicesApplyTheRulesOfItem3 covers only "equal".
func TestServicesDropAProtectedNameItsParentAndItsChild(t *testing.T) {
	for _, from := range []string{"admin", "base"} {
		t.Run(from, func(t *testing.T) {
			b, prot := protectedSource(t, from)
			ex := exportOf(t, map[string][]string{
				"google":  {"domain:google.com", "domain:" + protEqual, "full:" + protUnder, "domain:" + protAbove},
				"gmail":   {"domain:gmail.com"},
				"youtube": {"domain:youtube.com", "domain:" + protUnder},
			}, "google", "gmail", "youtube")
			l := ApplyOverrides(b, Overrides{})
			out := BuildServices(ServiceInput{Base: b.Services, Export: ex, Denylist: l.Denylist, Protected: prot, Parents: l.Parents, Sentinels: b.Sentinels, Rows: l.Rows})
			// google: three drops; youtube: its one under entry. The count is per rule over the whole run.
			if got := out.Report.Drops.Total("protected"); got != 4 {
				t.Errorf("protected drops = %d, want 4 (%v)", got, out.Report.Drops)
			}
			for _, s := range []string{"google", "youtube"} {
				for _, n := range []string{protEqual, protUnder, protAbove} {
					if slices.Contains(domainsOf(out, s), n) {
						t.Errorf("%s still holds %s", s, n)
					}
				}
			}
			if !slices.Contains(domainsOf(out, "google"), "google.com") || !slices.Contains(domainsOf(out, "youtube"), "youtube.com") {
				t.Errorf("the control domains are gone: %v %v", domainsOf(out, "google"), domainsOf(out, "youtube"))
			}
		})
	}
}

// T-157 (a), spec 9.2: the release path (Run) hands the effective protected set to the filter build. TestEveryFilterDropsAProtectedNameItsParentAndItsChild
// calls BuildFilters with a set it made itself, so a Run that stopped passing lists.Protected (or passed a set built from the base file alone, ignoring the
// admin's add) would leave every test green. Here one nocoin file carries the base protected name, one name under it, one above it, a name only the admin
// protects, and an ordinary name; Run builds it twice, once with the base set alone and once with the admin's add. Replacing `Protected: lists.Protected` in
// Run with an empty set drops 0 and fails both runs; passing the base set without ApplyOverrides' admin add fails the second run (3 drops, not 4).
func TestRunPassesTheEffectiveProtectedSetToTheFilterBuild(t *testing.T) {
	const adminOnly = "club.admin.example"
	for _, c := range []struct {
		name  string
		add   []string
		drops int
		held  []string // listed names that must still be in the table
		gone  []string // listed names that must be out of it
	}{
		{"base set alone", nil, 3, []string{adminOnly, "keep.example"}, []string{protEqual, protUnder, protAbove}},
		{"with the admin's add", []string{adminOnly}, 4, []string{"keep.example"}, []string{protEqual, protUnder, protAbove, adminOnly}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := runInput(t)
			files := baseFiles()
			files[base.FileProtected] = []byte("shaparak.ir\nbank.example\n" + protEqual + "\n")
			b, err := base.Parse(files)
			if err != nil {
				t.Fatal(err)
			}
			r.in.Base = b
			r.in.Over = Overrides{ProtectedAdd: c.add}
			r.in.Revs.(*MemRevisions).Sources["nocoin"] = MemSource{Files: [][]byte{gz(t,
				"0.0.0.0 "+protEqual+"\n0.0.0.0 "+protUnder+"\n0.0.0.0 "+protAbove+"\n0.0.0.0 "+adminOnly+"\n0.0.0.0 keep.example\n")}}
			out, err := Run(context.Background(), r.in)
			if err != nil {
				t.Fatalf("%v\n%+v", err, out)
			}
			const mode = source.ModeKey("crypto/standard")
			rep := out.Report.Modes[string(mode)]
			if rep == nil || rep.Before != 5 || rep.Drops.Total("protected") != c.drops || rep.After != 5-c.drops {
				t.Fatalf("crypto/standard report = %+v, want 5 before, %d protected drops", rep, c.drops)
			}
			var key [16]byte
			copy(key[:], r.in.Key)
			fo := &FiltersOutput{Tables: out.Filters}
			for _, n := range c.gone {
				if tableHolds(t, r.st, fo, mode, key[:], n, true) {
					t.Errorf("%s is in the table of %s but is protected", n, mode)
				}
			}
			for _, n := range c.held {
				if !tableHolds(t, r.st, fo, mode, key[:], n, true) {
					t.Errorf("%s is not in the table of %s but no rule drops it", n, mode)
				}
			}
		})
	}
}
