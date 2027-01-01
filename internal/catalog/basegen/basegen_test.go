package basegen

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

const testSuffix = "vmlab-faults.com"

var testNow = time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

func testSeed() fs.FS { return os.DirFS(filepath.Join("..", "..", "..", "migrations", "seed")) }

func build(t *testing.T, v Variant) (Made, *base.Base) {
	t.Helper()
	made, err := Build(Options{Variant: v, Suffix: testSuffix, Seed: testSeed(), Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	b, err := base.Parse(made.Files)
	if err != nil {
		t.Fatal(err)
	}
	return made, b
}

type shape struct {
	services, domains, full, maxDomains, iranian, iranianDomains, geosite, aliases int
	rows, hostRows, flagged, deny, protected, denylist, parents, common            int
	government, rewrites                                                           int
}

func shapeOf(made Made, b *base.Base) shape {
	s := shape{services: len(b.Services), rows: len(b.NoRedirect), deny: len(b.NoRedirectDeny), protected: len(b.Protected),
		denylist: len(b.Denylist), parents: len(b.Parents), common: len(b.Common), rewrites: len(b.Rewrites),
		government: bytes.Count(made.Files[base.FileGovernment], []byte("\n"))}
	for _, sv := range b.Services {
		s.domains += len(sv.Domains)
		s.maxDomains = max(s.maxDomains, len(sv.Domains))
		s.aliases += len(sv.Aliases)
		s.geosite += len(sv.Geosite)
		if sv.Iranian {
			s.iranian++
			s.iranianDomains += len(sv.Domains)
		}
		for _, d := range sv.Domains {
			if d.Kind == check.KindFull {
				s.full++
			}
		}
	}
	for _, r := range b.NoRedirect {
		if r.Row.Scope == check.ScopeHost {
			s.hostRows++
		}
		if len(r.Flags) > 0 {
			s.flagged++
		}
	}
	return s
}

// The base of the rehearsal is the real one's size, or the times and the memory the run records are about something else.
//
// Mutations that fail it: a count of the sharing of the domains off by one; a Second that adds or removes nothing; a variant that
// loses a list.
func TestEveryVariantHasTheRealSize(t *testing.T) {
	want := shape{services: Services, domains: Domains, full: FullDomains, maxDomains: MostDomains, iranian: IranianServices,
		iranianDomains: IranianDomains, geosite: GeositeNames, aliases: Aliases, rows: NeverProxied, hostRows: HostRows,
		flagged: FlaggedRows, deny: DenyNames, protected: ProtectedNames, denylist: DenylistNames, parents: ParentNames,
		common: CommonNames, government: GovernmentNames, rewrites: Rewrites}
	for _, v := range Variants() {
		w := want
		if v == Second || v == BuildFail {
			w.services += SecondAdded - SecondRemoved
			w.domains += 3 * (SecondAdded - SecondRemoved)
		}
		if v == Held || v == BuildFail {
			w.services, w.domains = w.services+1, w.domains+2
		}
		made, b := build(t, v)
		if got := shapeOf(made, b); got != w {
			t.Errorf("%s:\n got %+v\nwant %+v", v, got, w)
		}
	}
}

// seedHistory is the history of a panel before its first catalogue: the seeded services.
func seedHistory(t *testing.T) []check.HistoryEntry {
	t.Helper()
	rows, err := readSeedFile(testSeed(), seedServices, "slug", "wire_id")
	if err != nil {
		t.Fatal(err)
	}
	var out []check.HistoryEntry
	for _, r := range rows {
		out = append(out, check.HistoryEntry{Slug: r["slug"].(string), WireID: uint32(r["wire_id"].(float64))})
	}
	return out
}

func failed(j base.Judgement) []string {
	var out []string
	for _, l := range j.Lines {
		if l.Failed() {
			out = append(out, l.ID)
		}
	}
	return out
}

// Offline there is no history and every variant passes, so each becomes a bundle. On a panel the two with a service on a seeded id
// fail S1 and nothing else: a second failing line would hide which fault the case shows.
//
// Mutations that fail it: a held service on a free id; an Iranian domain that is not its own never-proxied row (S4); a made domain
// under a made never-proxied row (S4, S5); a name that is not canonical; a domain check dated past 90 days.
func TestEveryVariantGetsItsVerdict(t *testing.T) {
	history := seedHistory(t)
	for _, v := range Variants() {
		_, b := build(t, v)
		offline := base.Judge(base.JudgeInput{Base: b, Now: testNow})
		if got := failed(offline); len(got) != 0 || offline.Refused() {
			t.Errorf("%s offline: failed lines %v", v, got)
		}
		panel := base.Judge(base.JudgeInput{Base: b, History: history, Now: testNow})
		var want []string
		if v == Held || v == BuildFail {
			want = []string{"S1"}
		}
		if got := failed(panel); !slices.Equal(got, want) || panel.Refused() != (want != nil) {
			t.Errorf("%s on a seeded panel: failed lines %v, want %v", v, got, want)
		}
	}
}

// Second is what a person is shown when a later base is held, and what must still build once accepted: it differs, and it keeps
// more than 95 percent of the never-proxied rows.
//
// Mutations that fail it: a Second equal to First; one that renames so many rows that a release would refuse it.
func TestSecondDiffersFromFirstAndKeepsTheRows(t *testing.T) {
	_, a := build(t, First)
	_, b := build(t, Second)
	slugs := func(x *base.Base) map[string]bool {
		out := map[string]bool{}
		for _, s := range x.Services {
			out[s.Slug] = true
		}
		return out
	}
	old, next := slugs(a), slugs(b)
	added, removed := 0, 0
	for s := range next {
		if !old[s] {
			added++
		}
	}
	for s := range old {
		if !next[s] {
			removed++
		}
	}
	rows := map[string]bool{}
	for _, r := range b.NoRedirect {
		rows[r.Row.Pattern] = true
	}
	gone := 0
	for _, r := range a.NoRedirect {
		if !rows[r.Row.Pattern] {
			gone++
		}
	}
	if added != SecondAdded || removed != SecondRemoved || gone != SecondRows || float64(len(a.NoRedirect)-gone) < check.KeepShare*float64(len(a.NoRedirect)) {
		t.Fatalf("added %d, removed %d, rows gone %d of %d", added, removed, gone, len(a.NoRedirect))
	}
}

// The names the scenario asks a node for stand where the profile and the steps expect them.
//
// Mutations that fail it: the probe domain on a made service, which a profile cannot block before the import; a government or a
// direct name that is missing; a blocked or a redirected name that some list holds.
func TestTheProbeNamesStandInTheirLists(t *testing.T) {
	made, b := build(t, First)
	holder := ""
	for _, s := range b.Services {
		for _, d := range s.Domains {
			if d.Pattern == ProbeLabel+"."+testSuffix {
				holder = s.Slug
				if s.Iranian || d.Kind != check.KindDomain {
					t.Errorf("the probe domain is Iranian %v of kind %s", s.Iranian, d.Kind)
				}
			}
		}
	}
	if holder == "" || holder != made.ProbeSlug || !slices.ContainsFunc(seedHistory(t), func(h check.HistoryEntry) bool { return h.Slug == holder }) {
		t.Error("the probe domain is not held by the seeded service the generator names")
	}
	if !bytes.Contains(made.Files[base.FileGovernment], []byte("\n"+GovernmentLabel+"."+testSuffix+"\n")) {
		t.Error("the government list lacks its name")
	}
	if !slices.ContainsFunc(b.NoRedirect, func(r base.NoRedirectRow) bool { return r.Row.Pattern == DirectLabel+"."+testSuffix }) {
		t.Error("the never-proxied list lacks its row")
	}
	for name, file := range made.Files {
		for _, n := range []string{"blk." + testSuffix, "red." + testSuffix} {
			if bytes.Contains(file, []byte(n)) {
				t.Errorf("%s holds %s", name, n)
			}
		}
	}
}

// Nothing of the real catalogue is in a made base beyond the seed's never-proxied rows and the slug of the probe service: every
// other name is under a documentation domain or the lab's zone, and no seeded slug or display name is copied.
//
// Mutations that fail it: the seeded services listed whole; a real host in a list or in a rewrite name.
func TestNoRealNameButTheSeedsRows(t *testing.T) {
	nr, err := readSeedFile(testSeed(), seedNoRedirect, "pattern")
	if err != nil {
		t.Fatal(err)
	}
	seeded := map[string]bool{}
	for _, r := range nr {
		seeded[r["pattern"].(string)] = true
	}
	lab := func(n string) bool {
		for _, z := range []string{"example.com", "example.net", "example.org", testSuffix} {
			if check.Under(n, z) {
				return true
			}
		}
		return false
	}
	targets := append(wire.RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH), wire.RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_YOUTUBE)...)
	svc, err := readSeedFile(testSeed(), seedServices, "slug", "name_en", "name_fa")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range Variants() {
		made, b := build(t, v)
		var names []string
		for _, r := range b.NoRedirect {
			if !seeded[r.Row.Pattern] {
				names = append(names, r.Row.Pattern)
			}
		}
		for _, l := range [][]string{b.NoRedirectDeny, b.Protected, b.Denylist, b.Parents, b.Common} {
			names = append(names, l...)
		}
		names = append(names, strings.Fields(string(made.Files[base.FileGovernment]))...)
		for _, s := range b.Services {
			for _, d := range s.Domains {
				names = append(names, d.Pattern)
			}
		}
		for _, w := range b.Rewrites {
			names = append(names, w.Name)
			if !slices.Contains(targets, w.Target) {
				t.Errorf("%s: a rewrite points outside the closed list", v)
			}
		}
		for _, n := range names {
			if !lab(n) {
				t.Fatalf("%s: a name outside the documentation domains and the lab's zone", v)
			}
		}
		for _, s := range b.Services {
			for _, r := range svc {
				if s.Slug == r["slug"] && s.Slug != made.ProbeSlug || s.NameEN == r["name_en"] || s.NameFA == r["name_fa"] {
					t.Fatalf("%s: a seeded service's slug or name is in the base", v)
				}
			}
		}
	}
}

// One clock and one set of options give one set of bytes, so a bundle made twice of them is the same content and a difference
// between two runs is a change of the code.
//
// Mutations that fail it: a list written in the order of a map; a random id.
func TestBuildIsAFunctionOfItsOptions(t *testing.T) {
	for _, v := range Variants() {
		a, _ := build(t, v)
		b, _ := build(t, v)
		if len(a.Files) == 0 || len(a.Files) != len(b.Files) {
			t.Fatalf("%s: %d and %d files", v, len(a.Files), len(b.Files))
		}
		for name, x := range a.Files {
			if !bytes.Equal(x, b.Files[name]) {
				t.Errorf("%s: %s differs between two builds", v, name)
			}
		}
	}
}

// Mutations that fail it: a suffix under a documentation domain or under .ir taken; a seed without enough services taken; an
// unknown variant built as First.
func TestBuildRefusesWhatItCannotMake(t *testing.T) {
	few := func() fs.FS {
		doc, err := json.Marshal(seedFile{Columns: []string{"slug", "wire_id", "risk_flag", "allowed_regions", "redirect_allowed"},
			Rows: [][]any{{"one", 1, false, nil, true}, {"two", 2, false, nil, true}}})
		if err != nil {
			t.Fatal(err)
		}
		nr, err := fs.ReadFile(testSeed(), seedNoRedirect)
		if err != nil {
			t.Fatal(err)
		}
		return fstest.MapFS{seedServices: {Data: doc}, seedNoRedirect: {Data: nr}}
	}()
	good := Options{Variant: First, Suffix: testSuffix, Seed: testSeed(), Now: testNow}
	if _, err := Build(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Options){
		"an unknown variant":    func(o *Options) { o.Variant = "third" },
		"no suffix":             func(o *Options) { o.Suffix = "" },
		"one label":             func(o *Options) { o.Suffix = "lab" },
		"under .ir":             func(o *Options) { o.Suffix = "lab.ir" },
		"a documentation name":  func(o *Options) { o.Suffix = "lab.example.com" },
		"no seed":               func(o *Options) { o.Seed = nil },
		"a seed of two":         func(o *Options) { o.Seed = few },
		"no clock":              func(o *Options) { o.Now = time.Time{} },
		"a suffix not as typed": func(o *Options) { o.Suffix = "VMLab-faults.com" },
	} {
		o := good
		change(&o)
		if _, err := Build(o); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
