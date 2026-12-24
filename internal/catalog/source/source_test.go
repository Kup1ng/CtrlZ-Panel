package source

import (
	"encoding/json"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mustLoad(t *testing.T) *Registry {
	t.Helper()
	// The shipped file, whatever the build: these rules (K2) hold the registry a release carries, and a lab build's Load answers with the overlay.
	r, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	return r
}

// K2 (17.2): every entry has an allowed licence, a notice, expect and max_bytes, and only an own file has any_suffix_ok.
// Load enforces the rules; this pins what it let through.
func TestEmbeddedRegistryKeepsK2(t *testing.T) {
	r := mustLoad(t)
	if n := len(r.Sources()); n < 60 {
		t.Fatalf("only %d sources", n)
	}
	for _, s := range r.Sources() {
		if !AllowedLicence(s.Licence) {
			t.Errorf("%s: licence %q", s.ID, s.Licence)
		}
		if s.Notice == "" || s.MaxBytes <= 0 {
			t.Errorf("%s: notice or max_bytes missing", s.ID)
		}
		if s.Format.IsList() && s.Expect.Max == 0 && len(s.ExpectModes) == 0 {
			t.Errorf("%s: no expect", s.ID)
		}
		if s.AnySuffixOK && (s.Cut == nil || s.Cut.From != "base") {
			t.Errorf("%s: any_suffix_ok on a foreign list", s.ID)
		}
		if s.Format == FormatDomains && s.Match == "" {
			t.Errorf("%s: no match", s.ID)
		}
		// `announced` in the shipped file is the switch of the product: a panel built from it fetches the source on its own schedule. The
		// owner's yes of 2026-12-23 covers the real data run on GitHub Actions alone (Plan.md D167 item 12), whose pins live in
		// scripts/catalog-r1-pins.yaml. Catches: those pins written here. When the owner allows servers to fetch, record it in Plan.md
		// and change this check.
		if s.Fetchable() {
			t.Errorf("%s is fetchable before the owner allowed servers to fetch it", s.ID)
		}
	}
}

// K2: every mode of every seeded filter has a source (S8 reads the same table).
func TestEverySeededModeHasASource(t *testing.T) {
	raw, err := os.ReadFile("../../../migrations/seed/catalog_filter_mode.json")
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		Rows [][]any `json:"rows"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	r := mustLoad(t)
	want := map[ModeKey]bool{}
	for _, row := range seed.Rows {
		k := ModeKey(row[0].(string) + "/" + row[1].(string))
		want[k] = true
		if len(r.SourcesOf(k)) == 0 {
			t.Errorf("mode %s has no source", k)
		}
	}
	for _, m := range r.Modes() {
		if !want[m.Key] {
			t.Errorf("registry mode %s is not in the seed", m.Key)
		}
	}
	if len(want) != 38 {
		t.Fatalf("seed has %d modes, test expects 38", len(want))
	}
}

func TestNewDomainsAndCutsFollowTheSpec(t *testing.T) {
	r := mustLoad(t)
	nrd, ok := r.Get("hagezi-nrd")
	if !ok || len(nrd.URLs) != 4 || nrd.MaxBytes != MaxBytesNRD {
		t.Fatalf("hagezi-nrd: %+v", nrd)
	}
	if nrd.ExpectModes["last_week"].Min != 1200000 || nrd.ExpectModes["last_month"].Max != 20000000 {
		t.Fatalf("expect of 7 item 3 differs: %+v", nrd.ExpectModes)
	}
	if nrd.MaxAge.Std() != 72*time.Hour {
		t.Fatalf("max_age %v", nrd.MaxAge.Std())
	}
	ir, _ := r.Get("geosite/category-ir")
	if ir.Limits.RemovedPct != 5 || ir.Limits.AddedPct != 10 || ir.Licence != "MIT" || ir.Cut.From != "geosite" {
		t.Fatalf("category-ir: %+v", ir)
	}
	boot, _ := r.Get("bootmortis")
	if boot.Limits.RemovedPct != 5 || boot.Period.Std() != 7*24*time.Hour || boot.ChecksumURL == "" {
		t.Fatalf("bootmortis: %+v", boot)
	}
	gov, _ := r.Get("own/government")
	if !gov.AnySuffixOK || gov.Licence != LicenceOwn {
		t.Fatalf("government: %+v", gov)
	}
	if ddns, _ := r.Get("geosite/category-ddns"); !ddns.PrivateSuffixOK {
		t.Fatal("category-ddns needs private_suffix_ok (5.2)")
	}
	// The default age applies where nothing is said.
	if l, _ := r.Get("hagezi/light"); l.MaxAge.Std() != DefaultMaxAge || l.Period.Std() != DefaultPeriod {
		t.Fatalf("defaults: %+v", l)
	}
	if sb, _ := r.Get("stevenblack/fakenews"); sb.MaxAge.Std() != 180*24*time.Hour || sb.Match != MatchExact {
		t.Fatalf("fakenews: %+v", sb)
	}
}

func TestHostsAreClosedPerClass(t *testing.T) {
	r := mustLoad(t)
	f := strings.Join(r.Hosts(ClassFilters), " ")
	for _, h := range []string{"raw.githubusercontent.com", "github.com", releaseHost, "nsfw.oisd.nl", "adguardteam.github.io"} {
		if !strings.Contains(f, h) {
			t.Errorf("filters hosts lack %s: %s", h, f)
		}
	}
	if strings.Contains(f, "download.db-ip.com") {
		t.Error("a GeoIP host leaked into filters")
	}
	if g := r.Hosts(ClassGeoIP); strings.Join(g, " ") != "creativecommons.org download.db-ip.com" {
		t.Errorf("geoip hosts: %v", g)
	}
}

func TestMonthURL(t *testing.T) {
	got := MonthURL("https://download.db-ip.com/free/dbip-city-lite-{yyyy-mm}.mmdb.gz", time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if got != "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz" {
		t.Fatal(got)
	}
}

func TestExpectHelpers(t *testing.T) {
	e := Expect{Min: 10, Max: 100}
	if !e.Contains(10) || !e.Contains(100) || e.Contains(9) || e.Contains(101) {
		t.Error("Contains")
	}
	if e.NearMax(80) || !e.NearMax(81) {
		t.Error("NearMax is above 80% of max")
	}
}

// Each rule of 5.1 refuses a registry that breaks it.
func TestParseRefusals(t *testing.T) {
	base := `version: 1
sources:
  - id: a
    class: filters
    urls: [https://example.org/a.txt]
    format: domains
    licence: MIT
    licence_url: https://example.org/LICENSE
    notice: n
    expect: {min: 1, max: 10}
    max_bytes: 1000
    match: suffix
modes:
  f/standard: [a]
`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("the base case must pass: %v", err)
	}
	cases := map[string]string{
		"licence not allowed":      strings.Replace(base, "licence: MIT", "licence: CC-BY-NC-4.0", 1),
		"no licence":               strings.Replace(base, "licence: MIT", "licence: \"\"", 1),
		"own licence on a list":    strings.Replace(base, "licence: MIT", "licence: own", 1),
		"http url":                 strings.Replace(base, "https://example.org/a.txt", "http://example.org/a.txt", 1),
		"ip host":                  strings.Replace(base, "https://example.org/a.txt", "https://192.0.2.1/a.txt", 1),
		"credentials in url":       strings.Replace(base, "https://example.org/a.txt", "https://u:p@example.org/a.txt", 1),
		"port in url":              strings.Replace(base, "https://example.org/a.txt", "https://example.org:8443/a.txt", 1),
		"no notice":                strings.Replace(base, "notice: n", "notice: \"\"", 1),
		"no expect":                strings.Replace(base, "expect: {min: 1, max: 10}\n", "", 1),
		"min above max":            strings.Replace(base, "min: 1, max: 10", "min: 11, max: 10", 1),
		"no max_bytes":             strings.Replace(base, "max_bytes: 1000", "max_bytes: 0", 1),
		"max_bytes over ceiling":   strings.Replace(base, "max_bytes: 1000", "max_bytes: 300000000", 1),
		"any_suffix_ok on a list":  strings.Replace(base, "match: suffix", "match: suffix\n    any_suffix_ok: true", 1),
		"no match":                 strings.Replace(base, "    match: suffix\n", "", 1),
		"unknown key":              strings.Replace(base, "match: suffix", "match: suffix\n    max_byte: 3", 1),
		"bad id":                   strings.Replace(base, "id: a", "id: A", 1),
		"bad class":                strings.Replace(base, "class: filters", "class: other", 1),
		"mode names unknown":       strings.Replace(base, "[a]", "[b]", 1),
		"mode without sources":     strings.Replace(base, "[a]", "[]", 1),
		"announced without hash":   strings.Replace(base, "match: suffix", "match: suffix\n    announced: 2026-12-01", 1),
		"announced not a date":     strings.Replace(base, "match: suffix", "match: suffix\n    announced: yesterday", 1),
		"churn looser than the 30": strings.Replace(base, "match: suffix", "match: suffix\n    limits: {removed_pct: 40}", 1),
		"version needs a form":     strings.Replace(base, "match: suffix", "match: suffix\n    header: {required: [Version]}", 1),
		"duplicate id":             strings.Replace(base, "modes:", strings.SplitN(strings.SplitN(base, "sources:\n", 2)[1], "modes:", 2)[0]+"modes:", 1),
		"wrong version":            strings.Replace(base, "version: 1", "version: 2", 1),
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An announced source with a hash is fine.
	ok := strings.Replace(base, "match: suffix", "match: suffix\n    announced: 2026-12-01\n    licence_sha256: "+strings.Repeat("ab", 32), 1)
	r, err := Parse([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := r.Get("a"); !s.Fetchable() {
		t.Error("announced source with files should be fetchable")
	}
	if h, okh := func() (s Source, b bool) { s, b = r.Get("a"); return }(); !okh {
		t.Fatal("missing")
	} else if _, has := h.LicenceHash(); !has {
		t.Error("hash not decoded")
	}
}

func TestCutsInheritTheirParentsLicence(t *testing.T) {
	r := mustLoad(t)
	parent, _ := r.Get("geosite")
	c, _ := r.Get("geosite/category-porn")
	if c.Licence != parent.Licence || c.Notice != parent.Notice || c.LicenceURL != parent.LicenceURL {
		t.Fatalf("cut did not inherit: %+v", c)
	}
}

func TestDurationForms(t *testing.T) {
	doc := func(v string) string {
		return "version: 1\nsources:\n  - id: a\n    class: filters\n    urls: [https://example.org/a]\n    format: domains\n    licence: MIT\n    licence_url: https://example.org/L\n    notice: n\n    expect: {min: 1, max: 9}\n    max_bytes: 9\n    match: suffix\n    max_age: " + v + "\nmodes: {}\n"
	}
	for _, v := range []string{"0d", "-1d", "abc", "30m", "5000d", "0s"} {
		if _, err := Parse([]byte(doc(v))); err == nil {
			t.Errorf("duration %q accepted", v)
		}
	}
	if _, err := Parse([]byte(doc("30d"))); err != nil {
		t.Error(err)
	}
}

// A cut takes all four licence fields from its parent and may state none of them (S1-r1-11); a cut that did would be
// accepted or held apart from the export it is read from.
func TestACutMayNotStateItsOwnLicence(t *testing.T) {
	doc := func(extra string) string {
		return "version: 1\nsources:\n" +
			"  - id: p\n    class: filters\n    urls: [https://example.org/p.yml]\n    format: geosite-plain\n    licence: MIT\n    licence_url: https://example.org/L\n    notice: n\n    expect: {min: 1, max: 9}\n    max_bytes: 9\n" +
			"  - id: p/x\n    class: filters\n    format: geosite-plain\n    cut: {from: p, list: x}\n    expect: {min: 1, max: 9}\n    max_bytes: 9\n    match: suffix\n" + extra + "modes: {}\n"
	}
	if _, err := Parse([]byte(doc(""))); err != nil {
		t.Fatalf("the base case must pass: %v", err)
	}
	for name, extra := range map[string]string{
		"licence":        "    licence: CC0-1.0\n",
		"licence_url":    "    licence_url: https://example.org/other\n",
		"licence_sha256": "    licence_sha256: " + strings.Repeat("ab", 32) + "\n",
		"notice":         "    notice: mine\n",
	} {
		if _, err := Parse([]byte(doc(extra))); err == nil {
			t.Errorf("a cut stating %s was accepted", name)
		}
	}
}

// 5.2 marks exact where it means it; Perflyst's SmartTV.txt is not marked, so the default suffix applies (S1-r1-2).
func TestPerflystSmartTVIsASuffixList(t *testing.T) {
	s, ok := mustLoad(t).Get("perflyst/smarttv")
	if !ok || s.Match != MatchSuffix {
		t.Fatalf("perflyst/smarttv: %+v", s)
	}
}

// A directory name is one valid path element and is the same for no two ids, so the files of two sources never meet in one
// directory of a fetched run or a bundle (6.1).
func TestDirIsOnePathElementAndUniquePerID(t *testing.T) {
	r := mustLoad(t)
	seen := map[string]string{}
	for _, s := range r.Sources() {
		d := s.Dir()
		if !fs.ValidPath(d) || strings.Contains(d, "/") || d == "." {
			t.Errorf("%s: directory %q is not one path element", s.ID, d)
		}
		if other, dup := seen[d]; dup {
			t.Errorf("%s and %s share the directory %q", s.ID, other, d)
		}
		seen[d] = s.ID
	}
	slashed := Source{ID: "shadowwhisperer/ai"}
	if got := slashed.Dir(); got != "shadowwhisperer~ai" {
		t.Errorf("Dir() = %q", got)
	}
	// Underscores are legal in an id, so "__" must not stand for the slash.
	under := Source{ID: "a__b"}
	if under.Dir() == (&Source{ID: "a/_b"}).Dir() {
		t.Error("an underscore id collides with a slash id")
	}
}

// The two copies of a registry that differ from the file in what is announced. Catches: a copy that writes into the registry it was made
// from (a panel's registry would gain the pins of one run), a cut that keeps its parent's old hash, a pin of something that is not
// fetched, and a second hash taking the place of the first.
func TestWithPinsAndUnannouncedAreCopies(t *testing.T) {
	emb, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	before := emb.Sources()
	hash := strings.Repeat("ab", 32)
	got, err := emb.WithPins(map[string]string{"geosite": hash}, "2026-12-23")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"geosite", "geosite/category-ir"} {
		if s, _ := got.Get(id); s.LicenceSHA256 != hash {
			t.Errorf("%s: hash %q", id, s.LicenceSHA256)
		}
	}
	if s, _ := got.Get("geosite"); !s.Fetchable() || s.Announced != "2026-12-23" {
		t.Errorf("geosite: announced %q", s.Announced)
	}
	if !reflect.DeepEqual(before, emb.Sources()) {
		t.Fatal("the registry the copy was made from changed")
	}
	bare := got.Unannounced()
	for _, s := range bare.Sources() {
		if s.Announced != "" || s.LicenceSHA256 != "" {
			t.Errorf("%s: still announced %q or pinned", s.ID, s.Announced)
		}
	}
	if s, _ := got.Get("geosite"); !s.Fetchable() {
		t.Error("Unannounced changed the registry it was made from")
	}
	for name, pins := range map[string]map[string]string{
		"a cut":        {"geosite/category-ir": hash},
		"the base":     {"base": hash},
		"no source":    {"nobody": hash},
		"not a hash":   {"dbip": "abc"},
		"another hash": {"geosite": strings.Repeat("cd", 32)},
	} {
		if _, err := got.WithPins(pins, "2026-12-23"); err == nil {
			t.Errorf("%s was pinned", name)
		}
	}
}
