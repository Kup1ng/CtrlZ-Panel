package build

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

var now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func svcJSON(slug string, wire int, cat string, iranian bool, geosite []string, domains ...string) string {
	var ds []string
	for _, d := range domains {
		kind, p, _ := strings.Cut(d, " ")
		if p == "" {
			kind, p = "domain", d
		}
		ds = append(ds, fmt.Sprintf(`{"pattern":%q,"kind":%q,"source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}`, p, kind))
	}
	gs, _ := jsonList(geosite)
	return fmt.Sprintf(`{"slug":%q,"wire_id":%d,"category":%q,"name_en":%q,"name_fa":"نام","source":"own","license":"MIT","iranian":%v,"geosite":%s,"single_reviewed":true,"domains":[%s]}`,
		slug, wire, cat, slug, iranian, gs, strings.Join(ds, ","))
}

func jsonList(l []string) (string, error) {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = fmt.Sprintf("%q", s)
	}
	return "[" + strings.Join(q, ",") + "]", nil
}

func baseFiles(extra ...string) base.Files {
	svcs := append([]string{
		svcJSON("google", 1, "tools", false, []string{"google"}, "google.com"),
		svcJSON("gmail", 2, "tools", false, []string{"gmail"}, "gmail.com"),
		svcJSON("youtube", 3, "video", false, []string{"youtube"}, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, nil, "digikala.com", "digikala.ir"),
	}, extra...)
	return base.Files{
		base.FileServices:       []byte("[" + strings.Join(svcs, ",") + "]"),
		base.FileNoRedirect:     []byte("domain example-bank.com filtered-in-iran\nhost api.example-pay.com\n"),
		base.FileNoRedirectDeny: []byte("sanctions.example\n"),
		base.FileProtected:      []byte("shaparak.ir\nbank.example\n"),
		base.FileSentinels:      []byte("sentinels:\n  - host: google.com\n    services: [google]\n  - host: whatsapp.net\n    services: []\n"),
		base.FileDenylist:       []byte("cdn.example\n"),
		base.FileParents:        []byte("google.com\n"),
		base.FileRewrites: []byte(`[{"kind":"safe_search","name":"www.google.com","target":"forcesafesearch.google.com"},
			{"kind":"youtube","name":"www.youtube.com","target":"restrict.youtube.com"}]`),
		base.FileCommon:     []byte("apple.com\n"),
		base.FileGovernment: []byte("gov.example\n"),
		base.FileClickbait:  []byte("clickbait.example\n"),
		base.FileDrugs:      []byte("drugs.example\n"),
	}
}

func parsedBase(t *testing.T, extra ...string) *base.Base {
	t.Helper()
	b, err := base.Parse(baseFiles(extra...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// export writes the plain export of the geosite project in its one shape: a list is a name, its length and its rules.
func export(lists map[string][]string) string {
	var b strings.Builder
	b.WriteString("lists:\n")
	for _, n := range sortedKeys(lists) {
		fmt.Fprintf(&b, "  - name: %s\n    length: %d\n    rules:", n, len(lists[n]))
		if len(lists[n]) == 0 {
			b.WriteString(" []\n")
			continue
		}
		b.WriteByte('\n')
		for _, r := range lists[n] {
			fmt.Fprintf(&b, "      - %s\n", r)
		}
	}
	return b.String()
}

func exportOf(t *testing.T, lists map[string][]string, want ...string) *Export {
	t.Helper()
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	src, _ := reg.Get("geosite")
	w := map[string]bool{}
	for _, l := range want {
		w[l] = true
	}
	r, err := newReader(export(lists))
	if err != nil {
		t.Fatal(err)
	}
	ex, err := ReadExport(context.Background(), r, specOf(src), w)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func serviceInput(b *base.Base, ex *Export) ServiceInput {
	l := ApplyOverrides(b, Overrides{})
	return ServiceInput{Base: b.Services, Export: ex, Denylist: l.Denylist, Protected: l.Protected, Parents: l.Parents,
		Sentinels: b.Sentinels, Rows: l.Rows}
}

func domainsOf(o *ServicesOutput, slug string) []string {
	for _, s := range o.Services {
		if s.Slug == slug {
			var out []string
			for _, d := range s.Domains {
				out = append(out, d.Pattern)
			}
			return out
		}
	}
	return nil
}

func TestServicesApplyTheRulesOfItem3(t *testing.T) {
	b := parsedBase(t)
	ex := exportOf(t, map[string][]string{
		"google": {"domain:google.com", "domain:gmail.com", "full:www.google.com", "domain:shaparak.ir", "domain:cdn.example", "domain:ads.google.com:@ads"},
		"gmail":  {"domain:gmail.com", "domain:googlemail.com"},
		"youtube": {"domain:youtube.com", "domain:youtu.be", "domain:google.com", "domain:co.uk", "domain:example-bank.com",
			"domain:whatsapp.net", "domain:bank.example"},
	}, "google", "gmail", "youtube")
	out := BuildServices(serviceInput(b, ex))

	if got, want := domainsOf(out, "google"), []string{"google.com", "www.google.com"}; !slices.Equal(got, want) {
		t.Errorf("google = %v, want %v", got, want)
	}
	if got, want := domainsOf(out, "gmail"), []string{"gmail.com", "googlemail.com"}; !slices.Equal(got, want) {
		t.Errorf("gmail = %v, want %v", got, want)
	}
	if got, want := domainsOf(out, "youtube"), []string{"youtu.be", "youtube.com"}; !slices.Equal(got, want) {
		t.Errorf("youtube = %v, want %v", got, want)
	}
	d := out.Report.Drops
	for rule, want := range map[string]int{"other_base": 1, "tld": 1, "denylist": 1, "parent": 2, "suffix": 1, "no_redirect": 1, "sentinel": 1, "protected": 1} {
		if d.Total(rule) != want {
			t.Errorf("drops[%s] = %d, want %d (%v)", rule, d.Total(rule), want, d)
		}
	}
	if out.Report.Left.Total("ads") != 1 {
		t.Errorf("the ads rule was not counted: %v", out.Report.Left)
	}
}

func TestOnePatternHasOneOwner(t *testing.T) {
	b := parsedBase(t,
		svcJSON("drive", 6, "tools", false, []string{"drive"}, "drive.example"),
		svcJSON("docs", 7, "tools", false, []string{"docs"}, "docs.example"),
		svcJSON("sheets", 8, "tools", false, []string{"sheets"}, "sheets.example"),
		svcJSON("slides", 9, "tools", false, []string{"slides"}, "slides.example"))
	ex := exportOf(t, map[string][]string{
		"google": {}, "gmail": {}, "youtube": {},
		// drive holds fewer rules than docs, so it keeps the shared pattern; sheets and slides tie, and the lower wire id wins.
		"drive": {"domain:shared-one.example.org"}, "docs": {"domain:shared-one.example.org", "domain:a.example.org", "domain:b.example.org"},
		"sheets": {"domain:shared-two.example.org"}, "slides": {"domain:shared-two.example.org"},
	}, "google", "gmail", "youtube", "drive", "docs", "sheets", "slides")
	out := BuildServices(serviceInput(b, ex))
	has := func(slug, p string) bool { return slices.Contains(domainsOf(out, slug), p) }
	if !has("drive", "shared-one.example.org") || has("docs", "shared-one.example.org") {
		t.Error("the service with fewer rules did not take the pattern")
	}
	if !has("sheets", "shared-two.example.org") || has("slides", "shared-two.example.org") {
		t.Error("on a tie the lowest wire id did not take the pattern")
	}
}

func bigList(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("domain:%s%d.example.net", prefix, i)
	}
	return out
}

func TestGrowthIsHeldUntilTheAdminTakesTheRows(t *testing.T) {
	b := parsedBase(t, svcJSON("big", 10, "tools", false, []string{"big"}, "big.example"))
	ex := exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}, "big": bigList("g", 20)}, "google", "gmail", "youtube", "big")
	prev := map[string][]ImportRow{"big": {{check.KindDomain, "g0.example.net"}, {check.KindDomain, "g1.example.net"}, {check.KindDomain, "old.example.net"},
		{check.KindDomain, "g2.example.net"}, {check.KindDomain, "g3.example.net"}}}
	in := serviceInput(b, ex)
	in.Previous = prev
	out := BuildServices(in)
	if n := len(domainsOf(out, "big")); n != 1+5 {
		t.Fatalf("a service that would grow by 15 rows on 5 has %d domains, want its old rows (5) and its own (1)", n)
	}
	if len(out.Report.Held) != 1 || out.Report.Held[0].Reason != "growth" || out.Report.Held[0].RowsSHA256 == "" {
		t.Fatalf("held = %+v", out.Report.Held)
	}
	h := out.Report.Held[0]
	if len(h.Added) != heldSample || h.Old != 5 || h.New != 20 {
		t.Errorf("the held entry says %+v", h)
	}

	// A digest of other rows takes nothing; the digest of these rows takes them.
	in.Take = map[string]string{"big": strings.Repeat("0", 64)}
	if out := BuildServices(in); len(domainsOf(out, "big")) != 6 {
		t.Error("a wrong digest took the new rows")
	}
	in.Take = map[string]string{"big": h.RowsSHA256}
	out = BuildServices(in)
	if n := len(domainsOf(out, "big")); n != 21 {
		t.Fatalf("with the digest the service has %d domains, want 21", n)
	}
	if len(out.Report.Held) != 0 {
		t.Errorf("a taken service is still listed: %+v", out.Report.Held)
	}
}

func TestShrinkIsHeldToo(t *testing.T) {
	b := parsedBase(t, svcJSON("shrinker", 10, "tools", false, []string{"s"}, "shrinker.example"))
	ex := exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}, "s": bigList("s", 4)}, "google", "gmail", "youtube", "s")
	var old []ImportRow
	for i := 0; i < 10; i++ {
		old = append(old, ImportRow{check.KindDomain, fmt.Sprintf("s%d.example.net", i)})
	}
	in := serviceInput(b, ex)
	in.Previous = map[string][]ImportRow{"shrinker": old}
	out := BuildServices(in)
	if len(out.Report.Held) != 1 || out.Report.Held[0].Reason != "shrink" {
		t.Fatalf("held = %+v", out.Report.Held)
	}
	if n := len(domainsOf(out, "shrinker")); n != 11 {
		t.Errorf("shrinker has %d domains, want its 10 old rows and its own", n)
	}
}

func TestAServiceOverItsLimitKeepsPreviousRowsOrNone(t *testing.T) {
	b := parsedBase(t, svcJSON("huge", 10, "tools", false, []string{"huge"}, "huge.example"))
	ex := exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}, "huge": bigList("h", source.MaxServiceDomains+1)}, "google", "gmail", "youtube", "huge")
	in := serviceInput(b, ex)
	out := BuildServices(in)
	if n := len(domainsOf(out, "huge")); n != 1 {
		t.Fatalf("a new service over its limit has %d domains, want only its own", n)
	}
	if len(out.Report.Held) != 1 || out.Report.Held[0].Reason != "limit" {
		t.Fatalf("held = %+v", out.Report.Held)
	}
	// An admin's digest cannot take rows the limit cuts.
	in.Take = map[string]string{"huge": out.Report.Held[0].RowsSHA256}
	if n := len(domainsOf(BuildServices(in), "huge")); n != 1 {
		t.Errorf("the digest took rows over the limit: %d", n)
	}
	in.Previous = map[string][]ImportRow{"huge": {{check.KindDomain, "h1.example.net"}}}
	in.Take = nil
	if n := len(domainsOf(BuildServices(in), "huge")); n != 2 {
		t.Errorf("with a previous row that fits the service has %d domains, want 2", n)
	}
}

func TestOverridesApplyToServicesAndLists(t *testing.T) {
	b := parsedBase(t)
	in := serviceInput(b, exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}}, "google", "gmail", "youtube"))
	in.Over = Overrides{
		DomainAdd:    map[string][]check.Domain{"gmail": {{Pattern: "inbox.example", Kind: check.KindDomain}}},
		DomainRemove: map[string][]string{"youtube": {"youtube.com"}},
	}
	out := BuildServices(in)
	if !slices.Contains(domainsOf(out, "gmail"), "inbox.example") {
		t.Error("an admin's domain is missing")
	}
	if slices.Contains(domainsOf(out, "youtube"), "youtube.com") {
		t.Error("an admin's remove did not remove a base domain")
	}
	l := ApplyOverrides(b, Overrides{ProtectedAdd: []string{"new.example"}, ProtectedRemove: []string{"bank.example"},
		NoRedirectAdd: []check.Row{{Pattern: "added.example", Scope: check.ScopeDomain}}, NoRedirectRemove: []string{"example-bank.com"}})
	if !l.Protected.Has("new.example") || l.Protected.Has("bank.example") {
		t.Error("protected overrides were not applied")
	}
	keys := map[string]check.Origin{}
	for _, r := range l.Rows {
		keys[r.Pattern] = r.Origin
	}
	if keys["added.example"] != check.OriginAdmin {
		t.Error("an admin's row has no admin origin")
	}
	if _, ok := keys["example-bank.com"]; ok {
		t.Error("an admin's remove left a base row")
	}
}

func TestTheListOfNeverProxiedRanks(t *testing.T) {
	b := parsedBase(t)
	out := BuildServices(serviceInput(b, exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}}, "google", "gmail", "youtube")))
	l := ApplyOverrides(b, Overrides{})
	drops := DropMap{}
	imp := ImportOf([]string{"example.com", "www.shop.example.com", "sub.example.co.uk", "www.shad.ir", "com", "cdn.example", "sanctions.example",
		"google.com", "mail.google.com", "x.af", "digikala.com"}, check.ImportContext{Denylist: l.Denylist, Deny: l.Deny}, drops)
	rows, rep, err := FinalRows(out, imp, nil, Overrides{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.Pattern] = string(r.Scope) + "/" + string(r.Origin)
	}
	want := map[string]string{
		"example.com": "domain/import", "www.shop.example.com": "host/import", "sub.example.co.uk": "host/import",
		"digikala.com": "domain/base", "example-bank.com": "domain/base", "api.example-pay.com": "host/base",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("row %s = %q, want %q", p, got[p], w)
		}
	}
	for _, p := range []string{"www.shad.ir", "com", "cdn.example", "sanctions.example", "google.com", "mail.google.com", "x.af"} {
		if _, ok := got[p]; ok {
			t.Errorf("%s is in the list", p)
		}
	}
	if rep.Ranked.Count != 2 {
		t.Errorf("ranked = %d, want google.com and mail.google.com", rep.Ranked.Count)
	}
	for _, o := range []string{"tld", "labels", "af", "denylist", "deny", "invalid"} {
		_ = o
	}
	for rule, n := range map[string]int{"tld": 1, "af": 1, "denylist": 1, "deny": 1, "invalid": 1} {
		if drops.Total(rule) != n {
			t.Errorf("import drops[%s] = %d, want %d", rule, drops.Total(rule), n)
		}
	}
}

func TestTheAdminCannotRemoveARowAnIranianServiceGives(t *testing.T) {
	b := parsedBase(t)
	out := BuildServices(serviceInput(b, exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}}, "google", "gmail", "youtube")))
	rows, _, err := FinalRows(out, nil, nil, Overrides{NoRedirectRemove: []string{"digikala.com", "example-bank.com"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var keep, gone bool
	for _, r := range rows {
		keep = keep || r.Pattern == "digikala.com"
		gone = gone || r.Pattern == "example-bank.com"
	}
	if !keep || gone {
		t.Errorf("digikala.com kept = %v, example-bank.com present = %v", keep, gone)
	}
}

// newReader and specOf keep the export tests free of the registry's details.
func newReader(s string) (*strings.Reader, error) { return strings.NewReader(s), nil }

func TestFiltersDropByTheRulesOfSection64(t *testing.T) {
	reg, _ := source.Load()
	b := parsedBase(t)
	l := ApplyOverrides(b, Overrides{})
	common, _ := base.CanonicalSet(b.Common)
	st := &MemTables{}
	revs := &MemRevisions{Sources: map[string]MemSource{
		"nocoin": {Files: [][]byte{gz(t, strings.Join([]string{
			"0.0.0.0 coinhive.com", "0.0.0.0 mining.example", "0.0.0.0 co.uk", "0.0.0.0 www.bank.example", "0.0.0.0 google.com",
			"0.0.0.0 apple.com", "0.0.0.0 localhost"}, "\n"))}},
		// An own cut has an accepted revision when it is on; its bytes are the base file, which the build reads.
		"own/clickbait": {Files: [][]byte{gz(t, "")}},
		"hagezi-nrd":    {Modified: now.Add(-24 * time.Hour), Files: [][]byte{nrd(t, "a.example", "b.ir", "f.xn--mgba3a4f16a"), nrd(t, "c.example"), nrd(t, "d.example"), nrd(t, "e.example")}},
	}}
	key := []byte{1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	var karr [16]byte
	copy(karr[:], key)
	out, err := BuildFilters(context.Background(), FilterInput{Reg: reg, Revs: revs, Base: b, Store: st, Version: 7, Key: key, Now: now,
		Protected: l.Protected, Common: common, Sentinels: b.Sentinels, Watch: check.NewSet("c.example")})
	if err != nil {
		t.Fatal(err)
	}
	crypto := out.Report["crypto/standard"]
	if crypto.Before != 6 || crypto.After != 2 {
		t.Errorf("crypto before/after = %d/%d, want 6/2: %+v", crypto.Before, crypto.After, crypto)
	}
	for rule, n := range map[string]int{"suffix": 1, "protected": 1, "sentinel": 1, "common": 1} {
		if crypto.Drops.Total(rule) != n {
			t.Errorf("crypto drops[%s] = %d, want %d", rule, crypto.Drops.Total(rule), n)
		}
	}
	if !slices.ContainsFunc(out.Alerts, func(a Alert) bool { return a.Kind == "catalog_sentinel" }) {
		t.Error("a sentinel hit raised no alert")
	}
	// T-538: .ir and .ایران (xn--mgba3a4f16a) both leave the table and are both counted, in Last Week and in the Last Month that holds it.
	if wk, mo := out.Report["new-domains/last_week"], out.Report["new-domains/last_month"]; wk.After != 1 || mo.After != 4 || wk.IR != 2 || mo.IR != 2 {
		t.Errorf("new domains week %+v month %+v", wk, mo)
	}
	if !slices.Contains(out.Report["new-domains/last_month"].Registered, "c.example") {
		t.Error("a watched name among the last month names was not reported")
	}
	// An own cut reads the file of the base.
	if c := out.Report["clickbait/standard"]; c.After != 1 {
		t.Errorf("clickbait after = %d, want the one name of the base", c.After)
	}
	// Open the table as a node does.
	for _, m := range out.Tables {
		if m.Key != "crypto/standard" {
			continue
		}
		data, _ := st.Open(m.Hash)
		tab, err := gtable.Open(data)
		if err != nil {
			t.Fatal(err)
		}
		if tab.Count() != 2 || tab.CatalogVersion() != 7 || tab.Key() != karr {
			t.Errorf("table: count %d version %d", tab.Count(), tab.CatalogVersion())
		}
		n, _ := names.ParseUser("coinhive.com")
		if !tab.Contains(names.ExactKey(names.Hash64(karr, n.Wire()))) {
			t.Error("an exact entry is not in the table under its exact key")
		}
	}
}

// A pattern is registered again when the list holds it or its registrable name, and what is reported is the pattern (7 item 6); a row of the
// never-proxied list is matched the same way. Mutations: the registrable name is not watched or not matched (nothing but the exact pattern);
// every parent is watched, the suffix included (the list's co.uk flags brand.co.uk); a sibling counts (cdn.sibling.example); the listed name is
// reported in place of the pattern.
func TestAHitOfTheRegistrableNameIsAHitOfThePattern(t *testing.T) {
	services := []Service{{Service: check.Service{Domains: []check.Domain{{Pattern: "cdn.brand.example"}, {Pattern: "cdn.sibling.example"}, {Pattern: "brand.co.uk"}, {Pattern: "plain.example"}}}}}
	rows := []check.Row{{Pattern: "img.bank.example"}, {Pattern: "other.example"}}
	watch := check.NewSet()
	for _, d := range services[0].Domains {
		watchPattern(watch, d.Pattern)
	}
	for _, r := range rows {
		watchPattern(watch, r.Pattern)
	}
	var found []string
	for _, listed := range []string{"brand.example", "www.sibling.example", "co.uk", "plain.example", "bank.example"} {
		if watch.Has(listed) {
			found = append(found, listed)
		}
	}
	got := splitRegistered(found, services, rows)
	if !slices.Equal(got.Services, []string{"cdn.brand.example", "plain.example"}) || !slices.Equal(got.Rows, []string{"img.bank.example"}) {
		t.Errorf("registered again: services %v rows %v", got.Services, got.Rows)
	}
}

func TestNewDomainsIsEmptiedByItsRetention(t *testing.T) {
	reg, _ := source.Load()
	b := parsedBase(t)
	l := ApplyOverrides(b, Overrides{})
	revs := &MemRevisions{Sources: map[string]MemSource{
		"hagezi-nrd": {Modified: now.Add(-20 * 24 * time.Hour), Files: [][]byte{nrd(t, "a.example"), nrd(t, "c.example"), nrd(t), nrd(t)}},
	}}
	out, err := BuildFilters(context.Background(), FilterInput{Reg: reg, Revs: revs, Base: b, Store: &MemTables{}, Version: 1, Key: []byte{9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		Now: now, Protected: l.Protected})
	if err != nil {
		t.Fatal(err)
	}
	if wk := out.Report["new-domains/last_week"]; !wk.Expired || wk.After != 0 {
		t.Errorf("last week after 20 days: %+v", wk)
	}
	if mo := out.Report["new-domains/last_month"]; mo.Expired || mo.After != 2 {
		t.Errorf("last month after 20 days: %+v", mo)
	}
	if len(out.Refused) != 0 {
		t.Errorf("an expired mode is a refusal: %v", out.Refused)
	}
}

type fixtureRun struct {
	in Input
	st *MemTables
}

func runInput(t *testing.T) fixtureRun {
	t.Helper()
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	b := parsedBase(t)
	lists := map[string][]string{
		"google": {"domain:google.com", "full:www.google.com", "domain:gmail.com"}, "gmail": {"domain:googlemail.com"}, "youtube": {"domain:youtu.be"},
		"category-ir": {"domain:example.com", "domain:digikala.com"},
	}
	exp := gz(t, export(lists))
	modeWire := map[source.ModeKey]uint32{}
	filters := map[string]FilterMeta{}
	for i, m := range reg.Modes() {
		modeWire[m.Key] = uint32(i + 1)
		if _, ok := filters[m.Key.Filter()]; !ok {
			id := uint16(len(filters) + 1)
			filters[m.Key.Filter()] = FilterMeta{WireID: id, Native: id <= 20}
		}
	}
	st := &MemTables{}
	return fixtureRun{st: st, in: Input{
		Version: 42, Key: []byte{7, 7, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Now: now, Lab: true, Reg: reg, Base: b, Store: st, ModeWire: modeWire, Filters: filters,
		Revs: &MemRevisions{Sources: map[string]MemSource{
			"nocoin":              {Files: [][]byte{gz(t, "0.0.0.0 coinhive.com\n0.0.0.0 mining.example\n")}},
			"geosite":             {Files: [][]byte{exp}},
			"geosite/category-ir": {Files: [][]byte{exp}},
			"bootmortis":          {Files: [][]byte{gz(t, "shop.example.org\nwww.news.example.org\n")}},
		}},
	}}
}

func TestRunBuildsAVersionANodeCanRead(t *testing.T) {
	r := runInput(t)
	out, err := Run(context.Background(), r.in)
	if err != nil {
		t.Fatalf("%v\n%+v", err, out.Report.Lines)
	}
	ref, err := out.CatalogRef(r.in.ModeWire)
	if err != nil {
		t.Fatal(err)
	}
	if ref.CatalogVersion != 42 || len(ref.Tables) != len(r.in.Reg.Modes())+3 || len(ref.Rewrites) != 2 {
		t.Errorf("catalog ref: version %d tables %d rewrites %d", ref.CatalogVersion, len(ref.Tables), len(ref.Rewrites))
	}
	var key [16]byte
	copy(key[:], r.in.Key)
	open := func(h []byte) *gtable.Table {
		data, _ := r.st.Open(h)
		tab, err := gtable.Open(data)
		if err != nil {
			t.Fatal(err)
		}
		return tab
	}
	keyOf := func(name string, exact bool) uint64 {
		n, _ := names.ParseUser(name)
		h := names.Hash64(key, n.Wire())
		if exact {
			return names.ExactKey(h)
		}
		return names.SuffixKey(h)
	}
	var wires []uint32
	open(out.Service.Hash).Services(keyOf("gmail.com", false), func(w uint32) bool { wires = append(wires, w); return true })
	if !slices.Equal(wires, []uint32{2}) {
		t.Errorf("gmail.com is served by %v, want [2]", wires)
	}
	nr := open(out.NoRedir.Hash)
	for _, c := range []struct {
		n     string
		exact bool
		want  bool
	}{{"digikala.com", false, true}, {"api.example-pay.com", true, true}, {"api.example-pay.com", false, false}, {"example.com", false, true}, {"google.com", false, false}} {
		if got := nr.Contains(keyOf(c.n, c.exact)); got != c.want {
			t.Errorf("never-proxied table has %s (exact %v) = %v, want %v", c.n, c.exact, got, c.want)
		}
	}
	tools, _ := check.CategoryWire("tools")
	if _, svc, ok := open(out.Category.Hash).Category(keyOf("gmail.com", false)); !ok || uint16(svc) != tools {
		t.Errorf("gmail.com category = %d (found %v), want %d", svc, ok, tools)
	}
	if out.Report.Categories["tools"] != 2 || out.Report.Categories["shop"] != 1 {
		t.Errorf("categories = %v", out.Report.Categories)
	}
	for _, l := range out.Report.Lines {
		if l.Required && l.Failed() {
			t.Errorf("line %s fails: %+v", l.ID, l)
		}
	}
}

func TestTheSameInputsGiveTheSameBytes(t *testing.T) {
	a, err := Run(context.Background(), runInput(t).in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Run(context.Background(), runInput(t).in)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Service, b.Service) || !reflect.DeepEqual(a.Category, b.Category) || !reflect.DeepEqual(a.NoRedir, b.NoRedir) || !reflect.DeepEqual(a.Filters, b.Filters) {
		t.Fatal("two builds of one input differ: the compiler's hashes would move without a change")
	}
}

func TestAModeThatEmptiesWhileASourceHasARevisionRefusesTheRelease(t *testing.T) {
	r := runInput(t)
	r.in.Revs.(*MemRevisions).Sources["nocoin"] = MemSource{Files: [][]byte{gz(t, "0.0.0.0 google.com\n0.0.0.0 apple.com\n")}}
	out, err := Run(context.Background(), r.in)
	var re *RefusedError
	if !errors.As(err, &re) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if out == nil || len(out.Report.Lines) == 0 {
		t.Fatal("a refused build returns no report to store with the failed version")
	}
	if !strings.Contains(re.Error(), "crypto/standard") {
		t.Errorf("the refusal does not name the mode: %v", re)
	}
}

func TestARequiredLineStopsTheRelease(t *testing.T) {
	r := runInput(t)
	r.in.History = []check.HistoryEntry{{Slug: "gmail", WireID: 99}}
	_, err := Run(context.Background(), r.in)
	var re *RefusedError
	if !errors.As(err, &re) || !strings.Contains(re.Error(), "S1") {
		t.Fatalf("err = %v, want a refusal on S1", err)
	}
}

func TestMissingGeositeListIsReported(t *testing.T) {
	b := parsedBase(t, svcJSON("ghost", 10, "tools", false, []string{"nowhere"}, "ghost.example"))
	ex := exportOf(t, map[string][]string{"google": {}, "gmail": {}, "youtube": {}}, "google", "gmail", "youtube", "nowhere")
	out := BuildServices(serviceInput(b, ex))
	if len(out.Report.MissingLists) != 1 {
		t.Errorf("missing = %v", out.Report.MissingLists)
	}
}

func TestWithNoExportServicesKeepTheirPreviousRows(t *testing.T) {
	b := parsedBase(t)
	in := serviceInput(b, nil)
	in.Previous = map[string][]ImportRow{"gmail": {{check.KindDomain, "googlemail.com"}, {check.KindDomain, "cdn.example"}}}
	out := BuildServices(in)
	if got := domainsOf(out, "gmail"); !slices.Equal(got, []string{"gmail.com", "googlemail.com"}) {
		t.Errorf("gmail = %v: the previous row stays, the one the denylist covers goes", got)
	}
}

func nrd(t *testing.T, names ...string) []byte {
	t.Helper()
	return gz(t, "# Last modified: 25 Nov 2026 07:34 UTC\n# Version: 2026.1125.0734.25\n"+strings.Join(names, "\n")+"\n")
}

func specOf(src source.Source) parse.Spec { return parse.SpecFor(src) }

// A held service keeps its previous rows. When another service now owns one of them (it holds fewer rules), the kept row goes: a
// pattern with two owners fails S3 and every later build would be refused (S2-r1-1).
func TestAHeldServiceDoesNotKeepARowAnotherServiceNowOwns(t *testing.T) {
	b := parsedBase(t,
		svcJSON("held", 10, "tools", false, []string{"h"}, "held.example"),
		svcJSON("other", 11, "tools", false, []string{"u"}, "other.example"))
	ex := exportOf(t, map[string][]string{
		"google": {}, "gmail": {}, "youtube": {},
		"h": append(bigList("g", 20), "domain:shared.example.net"),
		"u": {"domain:shared.example.net"},
	}, "google", "gmail", "youtube", "h", "u")
	in := serviceInput(b, ex)
	in.Previous = map[string][]ImportRow{"held": {{check.KindDomain, "shared.example.net"}, {check.KindDomain, "g0.example.net"}, {check.KindDomain, "g1.example.net"},
		{check.KindDomain, "g2.example.net"}, {check.KindDomain, "g3.example.net"}}}
	out := BuildServices(in)
	if len(out.Report.Held) != 1 || out.Report.Held[0].Slug != "held" {
		t.Fatalf("held = %+v, want the one service that grows", out.Report.Held)
	}
	if !slices.Contains(domainsOf(out, "other"), "shared.example.net") {
		t.Errorf("the service with fewer rules lost the pattern: %v", domainsOf(out, "other"))
	}
	if slices.Contains(domainsOf(out, "held"), "shared.example.net") {
		t.Errorf("the held service kept a row another service owns: %v", domainsOf(out, "held"))
	}
	if got := len(domainsOf(out, "held")); got != 1+4 {
		t.Errorf("the held service has %d domains, want its own and the 4 previous rows it still owns", got)
	}
	seen := map[string]string{}
	for _, s := range out.Services {
		for _, d := range s.Domains {
			if o, ok := seen[d.Pattern]; ok {
				t.Errorf("%s is the domain of %s and of %s", d.Pattern, o, s.Slug)
			}
			seen[d.Pattern] = s.Slug
		}
	}
}

// An admin's domain of one service is a pattern it owns: another service's import row at or under it is dropped, not left to make
// two owners (S2-r1-2).
func TestAnImportRowOfAnAdminDomainOfAnotherServiceIsDropped(t *testing.T) {
	b := parsedBase(t, svcJSON("x", 10, "tools", false, []string{"x"}, "x.example"))
	ex := exportOf(t, map[string][]string{
		"google": {}, "gmail": {}, "youtube": {},
		"x": {"domain:foo.example.net", "domain:sub.foo.example.net", "domain:fine.example.net"},
	}, "google", "gmail", "youtube", "x")
	in := serviceInput(b, ex)
	in.Over = Overrides{DomainAdd: map[string][]check.Domain{"gmail": {{Pattern: "foo.example.net", Kind: check.KindDomain}}}}
	out := BuildServices(in)
	if got, want := domainsOf(out, "x"), []string{"fine.example.net", "x.example"}; !slices.Equal(got, want) {
		t.Errorf("x = %v, want %v", got, want)
	}
	if !slices.Contains(domainsOf(out, "gmail"), "foo.example.net") {
		t.Error("the admin's domain is missing")
	}
	if out.Report.Drops.Total("other_base") != 2 {
		t.Errorf("drops = %v", out.Report.Drops)
	}
	// A domain the admin removed is nobody's, so another service may import it.
	in.Over.DomainRemove = map[string][]string{"gmail": {"foo.example.net"}}
	if got := domainsOf(BuildServices(in), "x"); !slices.Contains(got, "foo.example.net") {
		t.Errorf("a removed admin domain still blocks the import: %v", got)
	}
}

// A name the admin removed from service B is B's no more: A's import row of it stays even when B's own lists hold the name too
// and B had a base row for it, so the name does not end with no service (S2-r2-1).
func TestAnAdminRemovedNameIsNotTheClaimOfTheServiceItWasRemovedFrom(t *testing.T) {
	b := parsedBase(t,
		svcJSON("x", 10, "tools", false, []string{"x"}, "x.example", "foo.example.net"),
		svcJSON("y", 11, "tools", false, []string{"y"}, "y.example"))
	ex := exportOf(t, map[string][]string{
		"google": {}, "gmail": {}, "youtube": {},
		"x": {"domain:foo.example.net"},
		"y": {"domain:foo.example.net"},
	}, "google", "gmail", "youtube", "x", "y")
	in := serviceInput(b, ex)
	in.Over = Overrides{DomainRemove: map[string][]string{"x": {"foo.example.net"}}}
	out := BuildServices(in)
	if !slices.Contains(domainsOf(out, "y"), "foo.example.net") {
		t.Errorf("the service the admin freed the name for lost it: y = %v", domainsOf(out, "y"))
	}
	if slices.Contains(domainsOf(out, "x"), "foo.example.net") {
		t.Errorf("the removed name is back in x: %v", domainsOf(out, "x"))
	}
}

// 6.6: an alert names a filter and counts; a list that repeats a sentinel host a million times is one alert (S2-r1-5).
func TestSentinelAlertsAreCountedPerFilterAndNameNoDomain(t *testing.T) {
	reg, _ := source.Load()
	b := parsedBase(t)
	l := ApplyOverrides(b, Overrides{})
	lines := strings.Repeat("0.0.0.0 google.com\n", 500)
	revs := &MemRevisions{Sources: map[string]MemSource{"nocoin": {Files: [][]byte{gz(t, lines+"0.0.0.0 mining.example\n")}}}}
	out, err := BuildFilters(context.Background(), FilterInput{Reg: reg, Revs: revs, Base: b, Store: &MemTables{}, Version: 1,
		Key: make([]byte, 16), Now: now, Protected: l.Protected, Sentinels: b.Sentinels})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Alerts) != 1 || out.Alerts[0] != (Alert{Kind: "catalog_sentinel", Filter: "crypto", Count: 500}) {
		t.Errorf("alerts = %+v, want one for the filter with the count", out.Alerts)
	}
}

// 5.5: a source that is off gives nothing, and that holds for the own files too (S2-r1-6).
func TestAnOwnCutThatIsOffGivesNothing(t *testing.T) {
	reg, _ := source.Load()
	b := parsedBase(t)
	l := ApplyOverrides(b, Overrides{})
	build := func(revs *MemRevisions) *FiltersOutput {
		out, err := BuildFilters(context.Background(), FilterInput{Reg: reg, Revs: revs, Base: b, Store: &MemTables{}, Version: 1,
			Key: make([]byte, 16), Now: now, Protected: l.Protected})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	on := build(&MemRevisions{Sources: map[string]MemSource{"own/drugs": {Files: [][]byte{gz(t, "")}}}})
	if on.Report["drugs/standard"] == nil || on.Report["drugs/standard"].After != 1 || !on.Found["own/drugs"] {
		t.Fatalf("with the cut on: %+v", on.Report["drugs/standard"])
	}
	off := build(&MemRevisions{})
	if off.Found["own/drugs"] || off.Report["drugs/standard"].After != 0 {
		t.Errorf("a switched-off own cut was built: %+v found %v", off.Report["drugs/standard"], off.Found["own/drugs"])
	}
}

// wrongCategories is a store that hands back, for the category table, another valid table: one that knows a single made-up key.
type wrongCategories struct{ *MemTables }

func (w *wrongCategories) Open(h []byte) ([]byte, error) {
	data, err := w.MemTables.Open(h)
	if err != nil {
		return nil, err
	}
	if tab, err := gtable.Open(data); err != nil || tab.Kind() != gtable.KindCategory {
		return data, nil
	}
	var buf bytes.Buffer
	if err := gtable.WriteCategories(&buf, 42, [16]byte{1}, []gtable.CategoryInput{{Keys: []uint64{2}, MaxLabels: 1, SvcCat: 101}}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// 6.4 item 4: a table that opens and answers wrongly refuses the release, and Run still returns the report with it (S2-r1-8).
func TestAWrongCategoryTableRefusesTheReleaseWithTheReport(t *testing.T) {
	r := runInput(t)
	r.in.Store = &wrongCategories{MemTables: r.st}
	out, err := Run(context.Background(), r.in)
	var re *RefusedError
	if !errors.As(err, &re) || out == nil || len(out.Report.Lines) == 0 {
		t.Fatalf("err = %v, out = %v: a wrong table must refuse with the report", err, out != nil)
	}
	if !strings.Contains(re.Error(), "category table") {
		t.Errorf("the refusal does not name the table: %v", re)
	}
}
