package preview

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The judgement of 9.2 with no database and no ClickHouse: a fake reader streams the groups, a fake source gives the compile input, and
// the catalog tables are built here with the builder of the shared module. What is under test is what the job decides: the two runs,
// the change, the marks and the bounds.

var (
	testKey  = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	profileP = uuid.MustParse("00000000-0000-7000-8000-000000000001")
	profileQ = uuid.MustParse("00000000-0000-7000-8000-000000000002")
	t0       = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
)

const (
	relaxedWire = uint32(1)<<16 | 1
	strictWire  = uint32(1)<<16 | 2
)

func maps() *store.CompilerMaps {
	return &store.CompilerMaps{
		Services: map[string]uint32{}, Locations: map[uuid.UUID]uint16{}, Regions: map[string][]string{},
		Filters: map[string]uint16{"ads": 1}, Modes: map[string]map[string]uint16{"ads": {"relaxed": 1, "strict": 2}},
	}
}

// table builds the filter table of one mode with suffix entries.
func table(t *testing.T, domains ...string) *gtable.Table {
	t.Helper()
	var es []gtable.Entry
	for _, d := range domains {
		n := names.MustString(d)
		es = append(es, gtable.Entry{Name: append([]byte(nil), n.Wire()...)})
	}
	data, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 7, Key: testKey, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tab, err := gtable.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

// fakeCatalog is the catalogue of P6 in miniature: relaxed lists ads.example, strict lists it and track.example.
type fakeCatalog struct {
	t     *testing.T
	asked []uint32
	err   error
	extra []string // more suffixes strict lists

	opened, released int // how often a set was handed out, and given back
}

func (c *fakeCatalog) Open(_ context.Context, _ store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, func(), error) {
	c.asked = wires
	if c.err != nil {
		return nil, nil, c.err
	}
	cat, err := policy.NewCatalog(nil, map[uint32]*gtable.Table{
		relaxedWire: table(c.t, "ads.example"),
		strictWire:  table(c.t, append([]string{"ads.example", "track.example"}, c.extra...)...),
	}, nil, nil, policy.Rewrite{})
	if err != nil {
		c.t.Fatal(err)
	}
	set, err := policy.NewCatalogSet(cat)
	if err != nil {
		c.t.Fatal(err)
	}
	c.opened++
	return set, func() { c.released++ }, nil
}

type fakeProfiles struct {
	byID  map[uuid.UUID]*compiler.ProfileData
	reads int
}

func (f *fakeProfiles) Profile(_ context.Context, _, id uuid.UUID, _ bool) (*compiler.ProfileData, *store.CompilerMaps, []uint32, bool, error) {
	f.reads++
	pd, ok := f.byID[id]
	if !ok {
		return nil, nil, nil, false, nil
	}
	return pd, maps(), []uint32{relaxedWire}, true, nil
}

// AnySourceRule implements ProfileSource: any profile of the fake with an enabled rule by source country.
func (f *fakeProfiles) AnySourceRule(context.Context, uuid.UUID) (bool, error) {
	for _, p := range f.byID {
		if p.SourceGeo() {
			return true, nil
		}
	}
	return false, nil
}

func profile(id uuid.UUID, filters []store.FilterRow, rules ...store.RuleRow) *compiler.ProfileData {
	return &compiler.ProfileData{ID: id, Filters: filters, Rules: rules, Folders: map[uuid.UUID]store.FolderRow{}}
}

func block(key string) store.RuleRow {
	return store.RuleRow{ID: uuid.New(), Key: key, MatchKind: "domain", Action: "block", Enabled: true}
}

type fakeReader struct {
	acc      analytics.Access
	groups   []analytics.PreviewName
	trunc    bool
	series   []analytics.SeriesPoint
	cov      analytics.Coverage
	accErr   error
	namesErr error
	gotNames []string
	withSrc  bool
}

func (f *fakeReader) Access(context.Context, uuid.UUID) (analytics.Access, error) {
	return f.acc, f.accErr
}

func (f *fakeReader) Names(_ context.Context, _ uuid.UUID, _ analytics.Access, _ uuid.UUID, _, _ time.Time, withSource bool, emit func(analytics.PreviewName) error) (bool, error) {
	f.withSrc = withSource
	if f.namesErr != nil {
		return false, f.namesErr
	}
	for _, g := range f.groups {
		if err := emit(g); err != nil {
			if errors.Is(err, analytics.ErrStop) {
				return true, nil
			}
			return false, err
		}
	}
	return f.trunc, nil
}

func (f *fakeReader) Series(_ context.Context, _ uuid.UUID, _ analytics.Access, _ uuid.UUID, ns []string, _, _ time.Time) ([]analytics.SeriesPoint, error) {
	f.gotNames = ns
	return f.series, nil
}

func (f *fakeReader) Coverage(context.Context, uuid.UUID, analytics.Access, uuid.UUID, time.Time, time.Time) (analytics.Coverage, error) {
	return f.cov, nil
}

func group(name string, q uint64, p1, p2 uuid.UUID, cname ...string) analytics.PreviewName {
	return analytics.PreviewName{Name: name, ProfileID: p1, Profile2ID: p2, QType: 1, Queries: q, CNAMEChain: cname}
}

func newRunner(t *testing.T, rd *fakeReader, src ProfileSource) (*Runner, *fakeCatalog) {
	t.Helper()
	cat := &fakeCatalog{t: t}
	return &Runner{cfg: Config{Reader: rd, Catalog: cat}, profiles: src}, cat
}

func job(from, to string) store.PreviewJob {
	return store.PreviewJob{ID: uuid.New(), ProfileID: profileP, FilterID: "ads", FromMode: from, ToMode: to, WindowDays: 2}
}

func access() analytics.Access {
	return analytics.Access{RawDays: 7, Now: t0, Levels: map[uuid.UUID]string{}}
}

func ads(mode string) []store.FilterRow {
	return []store.FilterRow{{FilterID: "ads", Enabled: true, Mode: mode}}
}

func TestOneModeToAnotherListsTheNamesThatChange(t *testing.T) {
	rd := &fakeReader{acc: access(), cov: analytics.Coverage{Share: 0.97311, Reasons: []string{"level"}},
		series: []analytics.SeriesPoint{{T: t0.Add(-time.Hour), Queries: 9}},
		groups: []analytics.PreviewName{
			group("track.example", 100, profileP, uuid.Nil), // relaxed bypasses it, strict blocks it
			group("ads.example", 50, profileP, uuid.Nil),    // both block it
			group("blocked.example", 30, profileP, uuid.Nil),
			group("clean.example", 20, profileP, uuid.Nil),
			// A CNAME hop decides, which the log keeps only in part: the item is approximate.
			group("cdn.example", 10, profileP, uuid.Nil, "track.example"),
		}}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"), block("blocked.example"))}}
	r, cat := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{Version: 7})
	if err != nil {
		t.Fatal(err)
	}
	if res.Names != 5 || res.Queries != 210 {
		t.Fatalf("judged %d names and %d queries", res.Names, res.Queries)
	}
	if res.Changed != 2 || res.ChangedQueries != 110 {
		t.Fatalf("changed %d names and %d queries: %+v", res.Changed, res.ChangedQueries, res.Items)
	}
	if want := 110.0 / 210.0; res.Share < want-1e-9 || res.Share > want+1e-9 {
		t.Fatalf("share %v, want %v", res.Share, want)
	}
	if len(res.Items) != 2 || res.Items[0].Name != "track.example" || res.Items[1].Name != "cdn.example" {
		t.Fatalf("items: %+v", res.Items)
	}
	first, second := res.Items[0], res.Items[1]
	if first.Before.Action != "bypass" || first.After.Action != "block" || first.After.Stage != "filter" || first.Approximate {
		t.Fatalf("first item: %+v", first)
	}
	if !second.Approximate || second.After.Action != "block" {
		t.Fatalf("a name decided by a CNAME hop is approximate: %+v", second)
	}
	// The rule decided in both runs, and nothing else did.
	if res.DecidedByRule != 1 {
		t.Fatalf("decided by rule: %d", res.DecidedByRule)
	}
	if res.CoveredShare != 0.9731 || len(res.Reasons) != 1 || res.Reasons[0] != "level" {
		t.Fatalf("coverage %v %v", res.CoveredShare, res.Reasons)
	}
	if len(res.Series) != 1 || len(rd.gotNames) != 2 {
		t.Fatalf("series %v for names %v", res.Series, rd.gotNames)
	}
	// The tables of both modes are open, whether the profile uses them or not.
	have := map[uint32]bool{}
	for _, w := range cat.asked {
		have[w] = true
	}
	if !have[relaxedWire] || !have[strictWire] {
		t.Fatalf("tables asked for: %v", cat.asked)
	}
	if res.To-res.From != 2*24*3600 || res.CatalogVersion != 7 {
		t.Fatalf("window %d to %d, catalog %d", res.From, res.To, res.CatalogVersion)
	}
}

func TestSwitchingAFilterOffAndOn(t *testing.T) {
	groups := []analytics.PreviewName{group("track.example", 5, profileP, uuid.Nil), group("ads.example", 4, profileP, uuid.Nil)}
	// Off: what strict blocked is let through.
	rd := &fakeReader{acc: access(), groups: groups}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("strict"))}}
	r, _ := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("strict", "off"), store.CatalogVersionRow{})
	if err != nil || res.Changed != 2 || res.Items[0].Before.Action != "block" || res.Items[0].After.Action != "bypass" {
		t.Fatalf("off: %v %+v", err, res)
	}
	// On, from a filter that is off: the same names are blocked.
	rd2 := &fakeReader{acc: access(), groups: groups}
	src2 := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("strict"))}}
	src2.byID[profileP].Filters[0].Enabled = false
	r2, _ := newRunner(t, rd2, src2)
	res, err = r2.judgeAll(context.Background(), uuid.New(), job("off", "strict"), store.CatalogVersionRow{})
	if err != nil || res.Changed != 2 || res.Items[0].Before.Action != "bypass" || res.Items[0].After.Action != "block" {
		t.Fatalf("on: %v %+v", err, res)
	}
}

func TestThePairsOtherProfileIsJudgedAsStored(t *testing.T) {
	// Q blocks clean.example as stored; with P's mode changed, the name is still blocked by Q, so it is no change. A name only P's
	// strict mode blocks, asked by the pair (Q, P), is.
	q := profile(profileQ, nil, block("clean.example"))
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed")), profileQ: q}}
	rd := &fakeReader{acc: access(), groups: []analytics.PreviewName{
		group("clean.example", 7, profileQ, profileP),
		group("track.example", 3, profileQ, profileP),
		group("track.example", 2, profileQ, profileP), // the same pair again: the stacks are made once, and the name is one row
	}}
	r, _ := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed != 1 || len(res.Items) != 1 || res.Items[0].Name != "track.example" || res.Items[0].Queries != 5 {
		t.Fatalf("%+v", res)
	}
	if src.reads != 2 { // P once, Q once however many groups name it
		t.Fatalf("profile reads: %d", src.reads)
	}
}

func TestAProfileThatIsGoneIsAnEmptySlot(t *testing.T) {
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"))}}
	rd := &fakeReader{acc: access(), groups: []analytics.PreviewName{group("track.example", 3, uuid.New(), profileP)}}
	r, _ := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil || res.Changed != 1 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestTheListOfChangedNamesIsBounded(t *testing.T) {
	var groups []analytics.PreviewName
	for i := 0; i < MaxItems+500; i++ {
		groups = append(groups, group(fmt.Sprintf("n%d.track.example", i), uint64(MaxItems+500-i), profileP, uuid.Nil))
	}
	rd := &fakeReader{acc: access(), groups: groups, trunc: true}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"))}}
	r, _ := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != MaxItems || !res.ItemsTruncated || res.Changed != MaxItems+500 || !res.Truncated {
		t.Fatalf("%d items, truncated %v, changed %d", len(res.Items), res.ItemsTruncated, res.Changed)
	}
}

func TestTheLongestNamesStayUnderTheBoundOfTheRow(t *testing.T) {
	// Names as the log keeps them: up to 253 bytes, each escaped byte four characters. The list stops at 512 KiB, which with the
	// totals and the series is far under the 1 MiB the table's CHECK allows once jsonb has spelled it with spaces.
	label := strings.Repeat("\200", 60)
	var groups []analytics.PreviewName
	for i := 0; i < MaxItems; i++ {
		groups = append(groups, group(fmt.Sprintf("%s.%s.%s%04d.example", label, label, strings.Repeat("\200", 55), i), 1, profileP, uuid.Nil))
	}
	rd := &fakeReader{acc: access(), groups: groups}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"))}}
	r, cat := newRunner(t, rd, src)
	cat.extra = []string{"example"} // strict blocks all of them, relaxed none
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxResultBytes {
		t.Fatalf("result of %d bytes is over %d", len(b), maxResultBytes)
	}
	if res.Changed != MaxItems || !res.ItemsTruncated || len(res.Items) >= MaxItems {
		t.Fatalf("changed %d, listed %d, truncated %v", res.Changed, len(res.Items), res.ItemsTruncated)
	}
}

func TestARetentionThatNoLongerCoversTheWindowCancelsTheJob(t *testing.T) {
	acc := access()
	acc.RawDays = 1
	rd := &fakeReader{acc: acc}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"))}}
	r, _ := newRunner(t, rd, src)
	_, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if !errors.Is(err, errCancelled) {
		t.Fatalf("got %v", err)
	}
	// A profile that is gone is the same end.
	rd2 := &fakeReader{acc: access()}
	r2, _ := newRunner(t, rd2, &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{}})
	if _, err := r2.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{}); !errors.Is(err, errCancelled) {
		t.Fatalf("got %v", err)
	}
}

func TestEveryEndOfTheJobIsAClosedCode(t *testing.T) {
	done, cancel := context.WithTimeout(context.Background(), -time.Second)
	defer cancel()
	cases := []struct {
		ctx  context.Context
		err  error
		want end
	}{
		{context.Background(), analytics.ErrUnavailable, failed(ErrUnavailable)},
		{context.Background(), fmt.Errorf("wrapped: %w", admission.ErrAnalyticsBusy), failed(ErrUnavailable)},
		{context.Background(), analytics.ErrTooHeavy, failed(ErrTooLarge)},
		{context.Background(), errCancelled, end{status: store.PreviewCancelled}},
		{context.Background(), errors.New("anything else"), failed(ErrInternal)},
		{done, analytics.ErrUnavailable, failed(ErrTimeout)},
	}
	for i, c := range cases {
		got := mapErr(c.ctx, c.err)
		if got.status != c.want.status || got.code != c.want.code {
			t.Errorf("case %d: %+v, want %+v", i, got, c.want)
		}
	}
	for _, code := range []string{ErrTimeout, ErrUnavailable, ErrTooLarge, ErrCatalogTooBig, ErrInternal} {
		if !endCode(code).Valid() {
			t.Errorf("%s is not a closed value", code)
		}
	}
}

func TestACatalogThatDoesNotOpenIsAnInternalEnd(t *testing.T) {
	rd := &fakeReader{acc: access()}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"))}}
	r, cat := newRunner(t, rd, src)
	cat.err = ErrCatalog
	if e := r.work(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{}); e.status != store.PreviewFailed || e.code != ErrInternal {
		t.Fatalf("%+v", e)
	}
}

func TestTheNamesOfTheLogReadBack(t *testing.T) {
	for _, s := range []string{"example.com", "a-b.c_d.example", "a\\.b.example", "x\\200y.example", "\\000.\\255", "xn--p1ai"} {
		n, ok := parseNorm(s)
		if !ok {
			t.Fatalf("%q does not parse", s)
		}
		if got := n.String(); got != s {
			t.Fatalf("%q reads back as %q", s, got)
		}
	}
	for _, s := range []string{"a..b", ".a", "a\\", "a\\2", "a\\999", "a\\x41", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130) + "com"} {
		if _, ok := parseNorm(s); ok {
			t.Fatalf("%q parses", s)
		}
	}
	if n, ok := parseNorm("."); !ok || !n.IsRoot() {
		t.Fatal("the root")
	}
}

func TestOnlyAnotherActionOrTargetIsAChange(t *testing.T) {
	a := outcome{Action: "block", Stage: "filter"}
	if differs(a, outcome{Action: "block", Stage: "rule"}) {
		t.Fatal("another stage is no change")
	}
	if !differs(a, outcome{Action: "bypass", Stage: "default"}) {
		t.Fatal("another action is")
	}
	if !differs(outcome{Action: "redirect", Target: "location", location: 1}, outcome{Action: "redirect", Target: "location", location: 2}) {
		t.Fatal("another location is")
	}
	if !differs(outcome{Action: "redirect", Target: "ip"}, outcome{Action: "redirect", Target: "host"}) {
		t.Fatal("another target is")
	}
}

func TestTheSourceCountryIsAskedForOnlyWithASourceRule(t *testing.T) {
	pd := profile(profileP, ads("relaxed"), store.RuleRow{ID: uuid.New(), Key: "@@IR", MatchKind: "src_cc", Action: "block", Enabled: true})
	if !pd.SourceGeo() {
		t.Fatal("a source rule is a source rule")
	}
	if profile(profileP, ads("relaxed")).SourceGeo() {
		t.Fatal("no rule, no source")
	}
	off := profile(profileP, nil, store.RuleRow{MatchKind: "src_cc", Enabled: false})
	if off.SourceGeo() {
		t.Fatal("a rule that is off is not asked for")
	}
}

func TestTheCountryOfAGroupDecidesTheGeoRule(t *testing.T) {
	// A rule by destination country decides before any filter: for a group answered from the US the two modes agree (and the geo level
	// decided in both), for one answered from Germany the filter decides and the modes differ.
	geo := store.RuleRow{ID: uuid.New(), Key: "@US", MatchKind: "dest_cc", Action: "bypass", Enabled: true}
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed"), geo)}}
	us, de := group("track.example", 5, profileP, uuid.Nil), group("track.example", 3, profileP, uuid.Nil)
	us.AnswerCountry, de.AnswerCountry = "US", "DE"
	rd := &fakeReader{acc: access(), groups: []analytics.PreviewName{us, de}}
	r, _ := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed != 1 || res.Items[0].Queries != 3 || res.DecidedByRule != 1 {
		t.Fatalf("changed %d, decided by rule %d, items %+v", res.Changed, res.DecidedByRule, res.Items)
	}
	// A decision of the geo level is approximate wherever it shows: the log keeps one country for a group.
	if o := outcomeOf(policy.Final{Action: policy.ActionBypass, Stage: policy.StageGeo}); !o.approx || !o.decided {
		t.Fatalf("%+v", o)
	}
	if o := outcomeOf(policy.Final{Action: policy.ActionBlock, Stage: policy.StageFilter}); o.approx || o.decided {
		t.Fatalf("%+v", o)
	}
}

func TestOneNameAskedByTwoPairsIsOneRow(t *testing.T) {
	// The log groups by the pair of profiles, so the same name arrives once for each pair that asked it. The person reads names: the
	// list holds it once, the name is counted once, and the queries of every group that changed join the row.
	q := profile(profileQ, nil)
	src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed")), profileQ: q}}
	rd := &fakeReader{acc: access(), groups: []analytics.PreviewName{
		group("track.example", 6, profileP, uuid.Nil),
		group("track.example", 4, profileQ, profileP),
		group("track.example", 1, profileP, profileQ),
		group("clean.example", 3, profileP, uuid.Nil),
		group("clean.example", 2, profileQ, profileP),
	}}
	r, _ := newRunner(t, rd, src)
	res, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Names != 2 || res.Queries != 16 {
		t.Fatalf("names %d, queries %d", res.Names, res.Queries)
	}
	if res.Changed != 1 || res.ChangedQueries != 11 || len(res.Items) != 1 || res.Items[0].Queries != 11 {
		t.Fatalf("changed %d, %d queries, items %+v", res.Changed, res.ChangedQueries, res.Items)
	}
	// The same name with another record type is another name.
	aaaa := group("track.example", 2, profileP, uuid.Nil)
	aaaa.QType = 28
	rd.groups = append(rd.groups, aaaa)
	res, err = r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{})
	if err != nil || res.Names != 3 || res.Changed != 2 || len(res.Items) != 2 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestASourceRuleOfAnyProfileAsksTheLogForTheCountry(t *testing.T) {
	// The evaluator runs a pair as one stack, so a source rule of the pair's other profile needs the country as much as the previewed
	// profile's own.
	srcRule := store.RuleRow{ID: uuid.New(), Key: "#IR", MatchKind: "src_cc", Action: "bypass", Enabled: true}
	for _, c := range []struct {
		name  string
		other *compiler.ProfileData
		want  bool
	}{
		{"no source rule anywhere", profile(profileQ, nil), false},
		{"a source rule of the pair's other profile", profile(profileQ, nil, srcRule), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			src := &fakeProfiles{byID: map[uuid.UUID]*compiler.ProfileData{profileP: profile(profileP, ads("relaxed")), profileQ: c.other}}
			rd := &fakeReader{acc: access(), groups: []analytics.PreviewName{group("track.example", 1, profileQ, profileP)}}
			r, _ := newRunner(t, rd, src)
			if _, err := r.judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), store.CatalogVersionRow{}); err != nil {
				t.Fatal(err)
			}
			if rd.withSrc != c.want {
				t.Fatalf("the log was asked for the country: %v, want %v", rd.withSrc, c.want)
			}
		})
	}
}
