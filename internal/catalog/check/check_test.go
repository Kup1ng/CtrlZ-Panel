package check

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

func TestNameHelpers(t *testing.T) {
	if c, ok := Canonical("Example.COM."); !ok || c != "example.com" {
		t.Fatalf("%q %v", c, ok)
	}
	if c, ok := Canonical("bücher.example"); !ok || c != "xn--bcher-kva.example" {
		t.Fatalf("%q %v", c, ok)
	}
	for _, bad := range []string{"", "a b.com", "1.2.3.4", "a..b"} {
		if _, ok := Canonical(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	for s, want := range map[string]bool{"ir": true, "a.ir": true, "xn--mgba3a4f16a": true, "a.xn--mgba3a4f16a": true, "air": false, "ir.com": false, "a.irx": false} {
		if UnderIR(s) != want {
			t.Errorf("UnderIR(%q) = %v", s, !want)
		}
	}
	if !Under("a.b.com", "b.com") || !Under("b.com", "b.com") || Under("ab.com", "b.com") {
		t.Error("Under")
	}
	for s, want := range map[string]bool{"com": true, "co.uk": true, "github.io": true, "example.com": false, "foo.github.io": false, "gov.ir": true, "example.invalid": false} {
		if IsPublicSuffix(s) != want {
			t.Errorf("IsPublicSuffix(%q) != %v", s, want)
		}
	}
	if IsICANNSuffix("github.io") || !IsICANNSuffix("co.uk") {
		t.Error("the sections differ")
	}
	if !IsIP("1.2.3.4") || !IsIP("::1") || !IsIP("[::1]") || IsIP("a.b") {
		t.Error("IsIP")
	}
}

// The name a list of new registrations would carry for a host (7 item 6). Mutations: the private section counts as a suffix (d1.cloudfront.net
// answers itself); the last two labels are taken (brand.co.uk answers co.uk); a bare suffix is answered (co.uk, com).
func TestRegistrableName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"pubby.indazn.com", "indazn.com"},
		{"brand.example", "brand.example"},
		{"cdn.brand.example", "brand.example"},
		{"a.b.brand.co.uk", "brand.co.uk"},
		{"www.shaparak.ir", "shaparak.ir"},
		{"d1.cloudfront.net", "cloudfront.net"},
		{"x.blogspot.co.uk", "blogspot.co.uk"},
		{"com", ""},
		{"co.uk", ""},
	} {
		got, ok := RegistrableName(c.in)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("RegistrableName(%q) = %q, %v, want %q", c.in, got, ok, c.want)
		}
	}
}

func TestSetRelations(t *testing.T) {
	s := NewSet("shop.example.com", "example.org")
	for n, want := range map[string][4]bool{
		//                         Has    Covers HasBelow Related
		"shop.example.com":   {true, true, true, true},
		"a.shop.example.com": {false, true, false, true},
		"example.com":        {false, false, true, true},
		"com":                {false, false, true, true},
		"other.example.com":  {false, false, false, false},
		"x.example.org":      {false, true, false, true},
		"notexample.org":     {false, false, false, false},
		"example.net":        {false, false, false, false},
	} {
		got := [4]bool{s.Has(n), s.Covers(n), s.HasBelow(n), s.Related(n)}
		if got != want {
			t.Errorf("%s: %v want %v", n, got, want)
		}
	}
	var nilSet *Set
	if nilSet.Has("a.com") || nilSet.Covers("a.com") || nilSet.Related("a.com") || nilSet.Len() != 0 {
		t.Error("nil set")
	}
}

func TestPatternRule(t *testing.T) {
	for _, c := range []struct {
		p    string
		kind ListKind
		want error
	}{
		{"example.com", ListNoRedirect, nil},
		{"example.com", ListProtected, nil},
		{"com", ListProtected, ErrPatternInvalid},
		{"co.uk", ListNoRedirect, ErrPatternInvalid},
		{"Example.com", ListProtected, ErrPatternInvalid},
		{"a b.com", ListDenylist, ErrPatternInvalid},
		{"1.2.3.4", ListDenylist, ErrPatternInvalid},
		{"github.io", ListDenylist, nil}, // a private suffix is no ICANN one
		{"gov.ir", ListProtected, nil},   // under .ir, so the suffix refusal does not apply
		{"gov.ir", ListNoRedirect, ErrTLDRule},
		{"shop.ir", ListNoRedirect, ErrTLDRule},
		{"shop.xn--mgba3a4f16a", ListNoRedirect, ErrTLDRule},
		{"shop.ir", ListService, nil},
		{"a.b.c.d.e.f.g.com", ListNoRedirect, nil},                 // 8 labels
		{"a.b.c.d.e.f.g.h.com", ListNoRedirect, ErrPatternInvalid}, // 9 labels
		{"a.b.c.d.e.f.g.h.com", ListService, nil},
	} {
		if err := Pattern(c.p, c.kind); !errors.Is(err, c.want) && !(err == nil && c.want == nil) {
			t.Errorf("Pattern(%q, %s) = %v, want %v", c.p, c.kind, err, c.want)
		}
	}
}

func TestClassifyImport(t *testing.T) {
	ctx := ImportContext{Denylist: NewSet("cdn.example.net"), Deny: NewSet("sanctioned.example")}
	for _, c := range []struct {
		in      string
		outcome ImportOutcome
		pattern string
		scope   Scope
	}{
		{"digikala.com", ImportRow, "digikala.com", ScopeDomain},
		{"www.digikala.com", ImportRow, "digikala.com", ScopeDomain},
		{"shop.digikala.com", ImportRow, "shop.digikala.com", ScopeHost},
		{"www.shop.digikala.com", ImportRow, "www.shop.digikala.com", ScopeHost},
		{"a.com.au", ImportRow, "a.com.au", ScopeDomain},
		{"foo.blogspot.com", ImportRow, "foo.blogspot.com", ScopeHost},
		{"digikala.ir", ImportTLD, "", ""},
		{"x.xn--mgba3a4f16a", ImportTLD, "", ""},
		{"shop.example.af", ImportAF, "", ""},
		{"co.uk", ImportSuffix, "", ""},
		{"blogspot.com", ImportSuffix, "", ""},
		{"com", ImportInvalid, "", ""},
		{"Bad.Example", ImportInvalid, "", ""},
		{"a.cdn.example.net", ImportDenylist, "", ""},
		{"cdn.example.net", ImportDenylist, "", ""},
		{"sanctioned.example", ImportDeny, "", ""},
		{"www.sanctioned.example", ImportDeny, "", ""},
		{"a.b.c.d.e.f.g.h.com", ImportLabels, "", ""},
	} {
		row, out := ClassifyImport(c.in, ctx)
		if out != c.outcome || row.Pattern != c.pattern || row.Scope != c.scope {
			t.Errorf("%s: %+v %s, want %s %s %s", c.in, row, out, c.outcome, c.pattern, c.scope)
		}
		if out == ImportRow && row.Origin != OriginImport {
			t.Errorf("%s: origin %s", c.in, row.Origin)
		}
	}
}

func TestMergeRows(t *testing.T) {
	got := MergeRows([]Row{
		{"b.com", ScopeHost, OriginImport},
		{"a.com", ScopeHost, OriginImport},
		{"a.com", ScopeDomain, OriginBase},
		{"b.com", ScopeHost, OriginAdmin},
		{"c.com", ScopeDomain, OriginImport},
		{"c.com", ScopeHost, OriginImport},
	})
	want := []Row{{"a.com", ScopeDomain, OriginBase}, {"b.com", ScopeHost, OriginAdmin}, {"c.com", ScopeDomain, OriginImport}}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("%+v", got)
	}
}

func svc(slug string, id uint32, cat string, doms ...Domain) Service {
	return Service{Slug: slug, WireID: id, Category: cat, NameEN: strings.ToUpper(slug), NameFA: "نام", Origin: OriginBase,
		Source: "wikidata", Licence: "CC0-1.0", NameFAReviewed: true, Domains: doms}
}

func dom(p string, o Origin) Domain {
	return Domain{Pattern: p, Kind: KindDomain, Origin: o, State: StateAlive}
}
func full(p string, o Origin) Domain {
	return Domain{Pattern: p, Kind: KindFull, Origin: o, State: StateAlive}
}

func mustFail(t *testing.T, r Result, substr string) {
	t.Helper()
	if !r.Failed() {
		t.Fatalf("%s passed, wanted a failure with %q", r.ID, substr)
	}
	if !strings.Contains(strings.Join(r.Samples, "\n"), substr) {
		t.Fatalf("%s: %v does not mention %q", r.ID, r.Samples, substr)
	}
}

func TestS1(t *testing.T) {
	good := []Service{svc("a", 1, "audio", dom("a.com", OriginBase)), svc("b-b", 2, "video"), {Slug: "mine", WireID: 1000000, Category: "tools", Origin: OriginAdmin}}
	hist := []HistoryEntry{{"a", 1}, {"b-b", 2}, {"gone", 3}}
	if r := S1(good, hist); r.Failed() || !r.Required {
		t.Fatalf("%+v", r)
	}
	one := func(mod func(s []Service)) []Service {
		c := append([]Service(nil), good...)
		mod(c)
		return c
	}
	mustFail(t, S1(one(func(s []Service) { s[0].Slug = "A_b" }), nil), "not a slug")
	mustFail(t, S1(one(func(s []Service) { s[1].Slug = "a" }), nil), "twice")
	mustFail(t, S1(one(func(s []Service) { s[0].Slug = "ir" }), nil), "reserved")
	mustFail(t, S1(one(func(s []Service) { s[1].WireID = 1 }), nil), "also")
	mustFail(t, S1(one(func(s []Service) { s[0].WireID = 0 }), nil), "wire id 0")
	mustFail(t, S1(one(func(s []Service) { s[0].WireID = 1000000 }), nil), "base id is below")
	mustFail(t, S1(one(func(s []Service) { s[2].WireID = 999999 }), nil), "admin id starts")
	mustFail(t, S1(one(func(s []Service) { s[0].Category = "music" }), nil), "category")
	// An id that was another slug's is never reused, and a slug keeps its id.
	mustFail(t, S1(one(func(s []Service) { s[0].WireID = 3 }), hist), "was gone's")
	mustFail(t, S1(one(func(s []Service) { s[0].WireID = 7 }), hist), "id changed")
	if r := S1(good[:1], hist); r.Failed() {
		t.Fatal("a service that left the base stays in the history and is no violation")
	}
}

func TestS2AndCounts(t *testing.T) {
	ok := svc("a", 1, "audio", dom("a.com", OriginBase))
	if c, why := Counts(ok); !c {
		t.Fatal(why)
	}
	for name, mod := range map[string]func(s *Service){
		"name_en":      func(s *Service) { s.NameEN = " " },
		"name_fa":      func(s *Service) { s.NameFA = "Apple" },
		"category":     func(s *Service) { s.Category = "x" },
		"licence":      func(s *Service) { s.Licence = "GPL-3.0" },
		"alive_domain": func(s *Service) { s.Domains = []Domain{{Pattern: "a.com", Kind: KindDomain, State: StateDead}} },
		"slug":         func(s *Service) { s.Slug = "A" },
	} {
		s := ok
		mod(&s)
		if c, why := Counts(s); c || why != name {
			t.Errorf("%s: %v %s", name, c, why)
		}
	}
	bad := ok
	bad.NameFA = "Apple"
	if r := S2([]Service{ok, bad}, nil); !r.Failed() || r.Required {
		t.Fatalf("%+v", r)
	}
	if r := S2([]Service{ok, bad}, map[string]string{"a": "closed 2026"}); r.Failed() || r.Info["accepted_losses"] != 1 {
		t.Fatalf("%+v", r)
	}
	if r := S2([]Service{ok, bad}, map[string]string{"a": " "}); !r.Failed() {
		t.Fatal("a loss needs its reason")
	}
	adminBad := bad
	adminBad.Origin = OriginAdmin
	if r := S2([]Service{adminBad}, nil); r.Failed() {
		t.Fatal("S2 judges the base only")
	}
}

func TestS3(t *testing.T) {
	deny := NewSet("cloudflare.net")
	in := S3Input{Denylist: deny, Services: []Service{
		svc("a", 1, "audio", dom("a.com", OriginBase), full("x.a.com", OriginBase)),
		svc("b", 2, "audio", dom("b.com", OriginBase)),
	}}
	if r := S3(in); r.Failed() || !r.Required {
		t.Fatalf("%+v", r)
	}
	bad := func(d Domain) S3Input {
		return S3Input{Denylist: deny, Services: []Service{svc("a", 1, "audio", d)}}
	}
	mustFail(t, S3(bad(dom("1.2.3.4", OriginBase))), "IP")
	mustFail(t, S3(bad(dom("x.cloudflare.net", OriginBase))), "denylist")
	mustFail(t, S3(bad(dom("cloudflare.net", OriginBase))), "denylist")
	mustFail(t, S3(bad(dom("co.uk", OriginBase))), "public suffix")
	mustFail(t, S3(bad(dom("github.io", OriginBase))), "public suffix")
	mustFail(t, S3(bad(dom("A.com", OriginBase))), "canonical")
	mustFail(t, S3(bad(Domain{Pattern: "a.com", Kind: "regexp"})), "kind")
	two := S3Input{Services: []Service{svc("a", 1, "audio", dom("x.com", OriginBase)), svc("b", 2, "audio", dom("x.com", OriginImport))}}
	mustFail(t, S3(two), "also a's")
	// A base is judged harder: a pattern listed twice and the pattern rule of every list.
	twice := S3Input{Base: true, Services: []Service{svc("a", 1, "audio", dom("x.com", OriginBase), full("x.com", OriginBase))}}
	mustFail(t, S3(twice), "twice")
	if r := S3(S3Input{Services: twice.Services}); r.Failed() {
		t.Fatal("a built version has one row a pattern, so the twice rule is a base rule")
	}
	lists := S3Input{Base: true, Lists: map[ListKind][]string{ListProtected: {"com"}, ListNoRedirect: {"shop.ir", "ok.example.com"}}}
	r := S3(lists)
	if r.Total != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestS4(t *testing.T) {
	nr := NewNoRedirect([]Row{{"digikala.com", ScopeDomain, OriginBase}, {"shop.example.com", ScopeHost, OriginImport}})
	ir := svc("digikala", 1, "shop", dom("digikala.com", OriginBase), dom("digikala.ir", OriginBase), dom("cdn.digikala.com", OriginBase))
	ir.Iranian = true
	foreign := svc("netflix", 2, "video", dom("netflix.com", OriginBase))
	if r := S4(S4Input{Services: []Service{ir, foreign}, NoRedirect: nr, Brands: []string{"digikala"}}); r.Failed() || !r.Required {
		t.Fatalf("%+v", r)
	}
	// An Iranian domain the list does not cover; a suffix domain covered only by a host row; a host covered by a host row.
	ir2 := ir
	ir2.Domains = []Domain{dom("aparat.com", OriginBase), dom("shop.example.com", OriginBase), full("shop.example.com", OriginBase)}
	r := S4(S4Input{Services: []Service{ir2}, NoRedirect: nr})
	if r.Total != 2 {
		t.Fatalf("aparat.com and the suffix on a host row must fail, the full on a host row must not: %+v", r)
	}
	// A foreign service with a base domain under .ir, or on the list; an import domain on the list is S5's business.
	f2 := svc("f", 3, "tools", dom("x.ir", OriginBase), dom("digikala.com", OriginBase), dom("y.com", OriginImport))
	mustFail(t, S4(S4Input{Services: []Service{f2}, NoRedirect: nr}), "x.ir")
	if r := S4(S4Input{Services: []Service{f2}, NoRedirect: nr}); r.Total != 2 {
		t.Fatalf("%+v", r)
	}
	// Offline, every brand must be an Iranian service.
	mustFail(t, S4(S4Input{Services: []Service{foreign}, NoRedirect: nr, Brands: []string{"netflix", "ghost"}}), "brand netflix")
}

func TestS5(t *testing.T) {
	nr := NewNoRedirect([]Row{
		{"bank.com", ScopeDomain, OriginBase},
		{"admin-list.com", ScopeHost, OriginAdmin},
		{"imported.com", ScopeDomain, OriginImport},
	})
	prot := NewSet("shaparak.ir", "central.example")
	good := []Service{
		svc("a", 1, "tools", dom("a.com", OriginBase), dom("b.a.com", OriginImport)),
		svc("b", 2, "tools", dom("other.com", OriginAdmin)),
	}
	if r := S5(S5Input{Services: good, NoRedirect: nr, Protected: prot}); r.Failed() || !r.Required {
		t.Fatalf("%+v", r)
	}
	for name, d := range map[string]struct {
		d    Domain
		want string
	}{
		"base row covers a base domain":       {dom("shop.bank.com", OriginBase), "covered by a base or admin row"},
		"base row equals an admin domain":     {dom("bank.com", OriginAdmin), "covered"},
		"host row equals a base domain":       {dom("admin-list.com", OriginBase), "covered"},
		"TLD covers a base domain":            {dom("x.ir", OriginBase), "covered"},
		"import row equals a base domain":     {dom("imported.com", OriginBase), "import row"},
		"import row under a base domain":      {dom("com", OriginBase), "import row"},
		"import row above a base domain":      {dom("x.imported.com", OriginBase), "import row"},
		"import domain under .ir":             {dom("x.ir", OriginImport), "under a TLD"},
		"import domain equal to protected":    {dom("shaparak.ir", OriginImport), "TLD"},
		"import domain under protected":       {dom("x.central.example", OriginImport), "protected"},
		"import domain above protected":       {dom("example", OriginImport), "protected"},
		"import domain related to a base row": {dom("sub.bank.com", OriginImport), "base or admin row"},
	} {
		r := S5(S5Input{Services: []Service{svc("s", 9, "tools", d.d)}, NoRedirect: nr, Protected: prot})
		if !r.Failed() || !strings.Contains(strings.Join(r.Samples, "\n"), d.want) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// An import row and an import domain may both stand, and Iranian services are not ranked against the list.
	both := svc("s", 9, "tools", dom("imported.com", OriginImport))
	if r := S5(S5Input{Services: []Service{both}, NoRedirect: nr, Protected: prot}); r.Failed() {
		t.Fatalf("%+v", r)
	}
	ir := svc("i", 8, "shop", dom("bank.com", OriginBase))
	ir.Iranian = true
	if r := S5(S5Input{Services: []Service{ir}, NoRedirect: nr, Protected: prot}); r.Failed() {
		t.Fatalf("%+v", r)
	}
}

// S10 judges the reviewed table too and counts who shows a letter. It catches: the table no longer read (no violation for a mapped service whose
// icon the manifest lacks), a service matched by its name (axios would count as shown), and the logo a service names no longer counted.
func TestS10ReadsTheReviewedLogoTable(t *testing.T) {
	mapped := svc("apple-music", 1, "audio", dom("a.com", OriginBase))
	near := svc("axios", 2, "news", dom("b.com", OriginBase))
	own := svc("not-in-the-table", 3, "news", dom("c.com", OriginBase))
	own.Logo = "telegram"
	all := map[string]bool{"applemusic": true, "axios": true, "telegram": true}
	if r := S10([]Service{mapped, near, own}, all); r.Failed() || r.Info["logo_shown"] != 2 || r.Info["logo_letter"] != 1 {
		t.Fatalf("%+v", r)
	}
	r := S10([]Service{mapped, near}, map[string]bool{})
	if r.Total != 1 || r.Info["logo_letter"] != 2 || !strings.Contains(r.Samples[0], "apple-music: the logo table") {
		t.Fatalf("a table icon with no manifest line fails: %+v", r)
	}
}

func TestS6S7S10(t *testing.T) {
	a := svc("apple-music", 1, "audio", dom("a.com", OriginBase))
	a.Aliases = []string{"Apple Music Classical"}
	b := svc("digikala", 2, "shop", dom("d.com", OriginBase), dom("e.com", OriginBase))
	b.Iranian = true
	r, cov := S6([]Service{a, b}, map[string][]string{"Audio": {"Apple Music", "Spotify", "apple-music-classical"}, "Shop": {"Digikala"}})
	if r.Failed() || r.Required {
		t.Fatalf("S6 has no floor: %+v", r)
	}
	au := cov.PerCategory["audio"]
	if au.Total != 3 || au.Matched != 2 || len(au.Missing) != 1 || au.Missing[0] != "Spotify" || len(cov.Iranian) != 1 {
		t.Fatalf("%+v", cov)
	}
	if r := S7([]Service{a, b}); r.Total != 1 {
		t.Fatalf("one-domain service: %+v", r)
	}
	a.SingleReviewed = true
	if r := S7([]Service{a, b}); r.Failed() {
		t.Fatalf("%+v", r)
	}
	a.Logo = "applemusic"
	b.NameFAReviewed = false
	if r := S10([]Service{a, b}, map[string]bool{}); r.Total != 1 || r.Info["name_fa_unreviewed"] != 1 {
		t.Fatalf("%+v", r)
	}
	if r := S10([]Service{a, b}, map[string]bool{"applemusic": true}); r.Failed() || r.Info["name_fa_unreviewed"] != 1 {
		t.Fatalf("unreviewed names are counted, not failed: %+v", r)
	}
}

func TestS8(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]ModeStatus{}
	for _, s := range reg.Sources() {
		all[s.ID] = ModeStatus{Accepted: true, Enabled: true}
	}
	if r := S8(reg, all); r.Failed() {
		t.Fatalf("%+v", r)
	}
	// A filter with a single source loses its mode with it; a filter with several keeps it.
	all["hagezi/gambling"] = ModeStatus{Accepted: true, Enabled: false}
	mustFail(t, S8(reg, all), "gambling/standard")
	all["hagezi/gambling"] = ModeStatus{Accepted: false, Enabled: true}
	mustFail(t, S8(reg, all), "gambling/standard")
	all["hagezi/gambling"] = ModeStatus{Accepted: true, Enabled: true}
	all["ut1/dating"] = ModeStatus{}
	if r := S8(reg, all); r.Failed() {
		t.Fatalf("dating has another source: %+v", r)
	}
	all["shadowwhisperer/dating"] = ModeStatus{}
	mustFail(t, S8(reg, all), "dating/standard")
}

func TestS9(t *testing.T) {
	// An empty or missing held-out sample measures nothing and fails the line (S1-r1-3).
	for _, sample := range [][]string{nil, {}} {
		r, _ := S9(S9Input{Sample: sample, NoRedirect: NewNoRedirect(nil), Before: -1})
		mustFail(t, r, "sample is empty")
	}
	nr := NewNoRedirect([]Row{{"a.com", ScopeDomain, OriginBase}, {"b.com", ScopeDomain, OriginBase}})
	sample := []string{"a.com", "x.a.com", "b.com", "c.ir", "d.com"}
	foreign := NewSet("evil.example")
	r, share := S9(S9Input{Sample: sample, NoRedirect: nr, Before: -1, Foreign: foreign, Rows: []Row{{"a.com", ScopeDomain, OriginBase}}})
	if r.Failed() || share != 0.8 {
		t.Fatalf("%+v %v", r, share)
	}
	mustFail(t, func() Result {
		r, _ := S9(S9Input{Sample: sample, NoRedirect: nr, Before: 0.9, Foreign: foreign})
		return r
	}(), "was 90.0%")
	mustFail(t, func() Result {
		r, _ := S9(S9Input{Sample: []string{"a.com", "z.com", "y.com"}, NoRedirect: nr, Before: -1})
		return r
	}(), "under 70%")
	mustFail(t, func() Result {
		r, _ := S9(S9Input{Sample: sample, NoRedirect: nr, Before: -1, Foreign: foreign, Rows: []Row{{"x.evil.example", ScopeHost, OriginImport}}})
		return r
	}(), "foreign row")
	if r, _ := S9(S9Input{Sample: sample, NoRedirect: nr, Before: 0.8, Foreign: foreign, Rows: []Row{{"evil.ir", ScopeDomain, OriginBase}}}); r.Failed() {
		t.Fatalf("as before is enough, and a .ir row is Iranian by the TLD: %+v", r)
	}
}

func TestS11(t *testing.T) {
	rows := func(n, from int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "domain:" + string(rune('a'+(from+i)%26)) + strings.Repeat("x", (from+i)/26) + ".com"
		}
		return out
	}
	floor := S11Input{NeverProxied: 100000, Protected: 100, Denylist: 50}
	if r := S11(floor); r.Failed() || !r.Required {
		t.Fatalf("%+v", r)
	}
	for name, mod := range map[string]func(*S11Input){
		"never-proxied": func(i *S11Input) { i.NeverProxied = 99999 },
		"protected":     func(i *S11Input) { i.Protected = 99 },
		"denylist":      func(i *S11Input) { i.Denylist = 49 },
	} {
		in := floor
		mod(&in)
		mustFail(t, S11(in), name)
		in.Lab = true
		if S11(in).Failed() {
			t.Errorf("%s: a lab build has no floor", name)
		}
	}
	// 95%: exactly at the edge passes, one below fails.
	prev := rows(1000, 0)
	cur := append(append([]string(nil), prev[:950]...), rows(50, 5000)...)
	in := floor
	in.Previous, in.Current = prev, cur
	if r := S11(in); r.Failed() || r.Info["kept"] != 950 {
		t.Fatalf("%+v", r)
	}
	in.Current = append(append([]string(nil), prev[:949]...), rows(51, 5000)...)
	mustFail(t, S11(in), "949 of 1000")
	in.Waived = true
	if S11(in).Failed() {
		t.Fatal("a revision a person decided waives the 95%")
	}
	in.Waived, in.Base = false, true
	if S11(in).Failed() {
		t.Fatal("a base is judged without the 95% (8.1)")
	}
	in.Base, in.Previous = false, nil
	if S11(in).Failed() {
		t.Fatal("the first build has nothing to keep")
	}
}

func TestLimits(t *testing.T) {
	ok := Sizes{Services: 5000, DomainsTotal: 100000, MaxDomainsOfOne: 2000, NoRedirect: 200000, Protected: 20000, Denylist: 5000, Aliases: 10000, Sentinels: 200, Rewrites: 2000}
	if Limits(ok).Failed() {
		t.Fatal("the limits are inclusive")
	}
	over := ok
	over.Services, over.Rewrites = 5001, 2001
	if r := Limits(over); r.Total != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestResultCapsSamples(t *testing.T) {
	var services []Service
	for i := 0; i < 100; i++ {
		services = append(services, Service{Slug: "A", WireID: uint32(i + 1), Category: "audio", Origin: OriginBase})
	}
	r := S1(services, nil)
	if r.Total < 100 || len(r.Samples) != MaxSamples {
		t.Fatalf("%d %d", r.Total, len(r.Samples))
	}
}

func nrdFile(name string, version string, keys ...uint64) NRDFile {
	h := parse.Header{}
	_ = h
	v, _ := time.Parse("2006-01-02 15:04", version)
	return NRDFile{Name: name, Stamps: parse.Stamps{Version: v, Modified: v}, Keys: keys}
}

func TestNRDChecks(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	mk := func() []NRDFile {
		return []NRDFile{
			nrdFile("nrd7", "2026-11-25 07:34", 1, 3, 5),
			nrdFile("nrd14", "2026-11-25 07:35", 2, 4),
			nrdFile("nrd21", "2026-11-25 07:36", 6),
			nrdFile("nrd28", "2026-11-25 07:37", 7, 8),
		}
	}
	if err := NRD(mk(), nil, now); err != nil {
		t.Fatal(err)
	}
	if w, m := NRDModeCounts(mk()); w != 3 || m != 8 {
		t.Fatalf("%d %d", w, m)
	}
	f := mk()
	f[3].Keys = []uint64{5, 9}
	if err := NRD(f, nil, now); err == nil || !strings.Contains(err.Error(), "both nrd7 and nrd28") {
		t.Fatalf("a name in two files: %v", err)
	}
	f = mk()
	f[1] = nrdFile("nrd14", "2026-11-24 07:35", 2, 4)
	if err := NRD(f, nil, now); err == nil || !strings.Contains(err.Error(), "not of one build") {
		t.Fatalf("a file of the build before: %v", err)
	}
	f = mk()
	f[2].Stamps.Version = time.Time{}
	if err := NRD(f, nil, now); err == nil {
		t.Fatal("no Version")
	}
	f = mk()
	f[0].Keys = []uint64{3, 1}
	if err := NRD(f, nil, now); err == nil || !strings.Contains(err.Error(), "sorted") {
		t.Fatalf("unsorted keys: %v", err)
	}
	if err := NRD(mk()[:3], nil, now); err == nil {
		t.Fatal("three files")
	}
	// Older than the accepted file of its place.
	acc := []parse.Stamps{{Version: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)}, {}, {}, {}}
	if err := NRD(mk(), acc, now); err == nil {
		t.Fatal("older than accepted")
	}
	// A date more than 24 h ahead of the clock.
	if err := NRD(mk(), nil, now.Add(-49*time.Hour)); err == nil {
		t.Fatal("ahead of the clock")
	}
}

func TestNRDRetention(t *testing.T) {
	mod := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		mode string
		days int
		want bool
	}{{ModeLastWeek, 14, false}, {ModeLastWeek, 15, true}, {ModeLastMonth, 35, false}, {ModeLastMonth, 36, true}, {"other", 400, false}} {
		got := NRDExpired(c.mode, mod, mod.Add(time.Duration(c.days)*24*time.Hour+time.Minute))
		if c.days == 14 || c.days == 35 {
			got = NRDExpired(c.mode, mod, mod.Add(time.Duration(c.days)*24*time.Hour))
		}
		if got != c.want {
			t.Errorf("%s after %d days: %v", c.mode, c.days, got)
		}
	}
	if NRDStale(mod, mod.Add(72*time.Hour), 72*time.Hour) || !NRDStale(mod, mod.Add(72*time.Hour+time.Second), 72*time.Hour) {
		t.Error("stale after 72 h")
	}
	if !DropIR("a.ir") || DropIR("a.com") {
		t.Error("DropIR")
	}
}
