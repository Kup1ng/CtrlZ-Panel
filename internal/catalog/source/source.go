package source

import (
	"bytes"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// embedded holds sources.yaml: read-only data baked in at build time.
//
//go:embed sources.yaml
var embedded embed.FS

// Class is the update class of OPS 6.1 that owns a source.
type Class string

const (
	ClassFilters  Class = "filters"
	ClassServices Class = "services"
	ClassGeoIP    Class = "geoip"
)

// GeoIPSourceID is the one source of the geoip class (p6-catalog 5.4). It is a name here, and not only a registry lookup, so that code which
// must tell a geoip revision from a catalogue one still can when a later release has dropped the source from sources.yaml: the rows of the
// revision outlive the registry entry.
const GeoIPSourceID = "dbip"

// Format is how a source's file is read (6.2). FormatMMDB and FormatBase are not list formats: a GeoIP file and the base
// of a services bundle have their own readers in later packages.
type Format string

const (
	FormatDomains     Format = "domains"
	FormatHosts       Format = "hosts"
	FormatAdblockDNS  Format = "adblock-dns"
	FormatGeositePlan Format = "geosite-plain"
	FormatMMDB        Format = "mmdb"
	FormatBase        Format = "base"
)

// IsList reports whether the format is one of the four list formats of 6.2.
func (f Format) IsList() bool {
	switch f {
	case FormatDomains, FormatHosts, FormatAdblockDNS, FormatGeositePlan:
		return true
	}
	return false
}

// Match says how a name of a source is matched: a suffix entry blocks the name and everything under it, an exact entry the
// name alone.
type Match string

const (
	MatchSuffix Match = "suffix"
	MatchExact  Match = "exact"
)

// Duration is a time.Duration that also reads "30d", because every age of 5 is a number of days.
type Duration time.Duration

// UnmarshalYAML reads "24h", "720h" or "30d".
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days <= 0 || days > 3650 {
			return fmt.Errorf("source: bad duration %q", s)
		}
		*d = Duration(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v <= 0 {
		return fmt.Errorf("source: bad duration %q", s)
	}
	*d = Duration(v)
	return nil
}

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Expect is the count a first revision must fall in (6.3 "range"). Max is a hard stop: the build's memory follows it.
type Expect struct {
	Min int64 `yaml:"min"`
	Max int64 `yaml:"max"`
}

// Churn tightens the 30% rule of 6.3 for a source whose list rarely moves (bootmortis, geosite/category-ir).
type Churn struct {
	RemovedPct int `yaml:"removed_pct"`
	AddedPct   int `yaml:"added_pct"`
}

// Header lists the keys a file must carry (hagezi: Last modified, Version, Number of entries) and the form of its dates.
type Header struct {
	Required []string `yaml:"required"`
	// DateForm names the one fixed form of the Version and Last modified values of the upstream: "hagezi" or "rfc3339".
	DateForm string `yaml:"date_form"`
}

// Cut says a source is a part of another one: a list of the geosite export, or a file of the base (5.2 `G x`, `own x`). A cut
// has its own revision, checks and hold, and takes the licence of its parent.
type Cut struct {
	From string `yaml:"from"`
	List string `yaml:"list"`
	File string `yaml:"file"`
}

// Source is one entry of the registry (5.1).
type Source struct {
	ID          string   `yaml:"id"`
	Class       Class    `yaml:"class"`
	URLs        []string `yaml:"urls"`
	ChecksumURL string   `yaml:"checksum_url"`
	// MaxParts says that the one URL is not the list but a manifest of the files the project splits it into, and how many of
	// them at most (parts.go). Zero for every other source.
	MaxParts int `yaml:"max_parts"`
	// Provider joins sources whose hosts belong to one provider: the fetch function sends them one request at a time, with a
	// wait between two (6.2). Empty is a source whose host is its own provider.
	Provider string `yaml:"provider"`
	Format   Format `yaml:"format"`
	Cut      *Cut   `yaml:"cut"`

	Licence       string `yaml:"licence"`
	LicenceURL    string `yaml:"licence_url"`
	LicenceSHA256 string `yaml:"licence_sha256"`
	Notice        string `yaml:"notice"`

	Period Duration `yaml:"period"`
	MaxAge Duration `yaml:"max_age"`

	Expect      Expect            `yaml:"expect"`
	ExpectModes map[string]Expect `yaml:"expect_modes"`
	Limits      Churn             `yaml:"limits"`
	MaxBytes    int64             `yaml:"max_bytes"`

	Match           Match  `yaml:"match"`
	PrivateSuffixOK bool   `yaml:"private_suffix_ok"`
	AnySuffixOK     bool   `yaml:"any_suffix_ok"`
	Header          Header `yaml:"header"`

	// Announced is the date the owner was told what this source downloads (fixed rule 4, OPS 9.1). A source without it is
	// never fetched.
	Announced string `yaml:"announced"`
}

// Fetchable reports whether the registry allows the fetch function to ask for this source: it has a URL of its own and the
// owner was told.
func (s *Source) Fetchable() bool { return len(s.URLs) > 0 && s.Announced != "" }

// Online reports whether the source has files of its own to fetch (a cut and the base have none).
func (s *Source) Online() bool { return len(s.URLs) > 0 }

// ModeKey names a mode of a filter in the registry: "ads-trackers/relaxed".
type ModeKey string

// Filter returns the filter slug of the key.
func (k ModeKey) Filter() string { f, _, _ := strings.Cut(string(k), "/"); return f }

// Mode returns the mode of the key.
func (k ModeKey) Mode() string { _, m, _ := strings.Cut(string(k), "/"); return m }

// Registry is the validated content of sources.yaml.
type Registry struct {
	sources []Source
	byID    map[string]int
	modes   map[ModeKey][]string
	order   []ModeKey
	// offline marks a registry whose URLs the panel must never fetch: the lab overlay, whose sources are announced so that the importer and
	// the offline fixture can read them, and whose host does not exist (lab.go). The importer and the manifest reader still use it.
	offline bool
}

type file struct {
	Version int                  `yaml:"version"`
	Defs    map[string]any       `yaml:"defs"`
	Sources []Source             `yaml:"sources"`
	Modes   map[ModeKey][]string `yaml:"modes"`
}

// DefaultPeriod and DefaultMaxAge apply where an entry says nothing (5.2: "Period 24 h and max_age 30 days").
const (
	DefaultPeriod = 24 * time.Hour
	DefaultMaxAge = 30 * 24 * time.Hour
)

// AllowedLicence is the closed list of 5.1. A non-commercial term or no licence is never allowed. "own" is the licence of a
// file the project wrote itself; only the base and its cuts carry it.

// LicenceOwn is the licence word of the base.
const LicenceOwn = "own"

// AllowedLicence reports whether an SPDX id may be used by a source.
func AllowedLicence(spdx string) bool {
	switch spdx {
	case "MIT", "CC0-1.0", "Unlicense", "BSD", "WTFPL", "CC-BY-4.0", "CC-BY-SA-4.0", "MPL-2.0", "GPL-3.0", LicenceOwn:
		return true
	}
	return false
}

var (
	idRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._!-]*(/[a-z0-9][a-z0-9._!-]*)?$`)
	modeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9_]+$`)
	hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	listRE = regexp.MustCompile(`^[a-z0-9][a-z0-9!_-]*$`)
	// A provider has no dot, so it can never be taken for a host name where the two name a queue of requests.
	providerRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// monthHole is the placeholder of a GeoIP URL for the month of the file.
const monthHole = "{yyyy-mm}"

// releaseHost is where a GitHub release asset redirects to; the fetch client must be allowed to follow it (5.1).
const releaseHost = "release-assets.githubusercontent.com"

// Load is the registry every consumer of the catalogue reads: the importers, the lab panel's worker, the admin and API routes, and the build
// side of `ctrlz-release`. In a release build it is the embedded registry. In a lab build it is the fixture overlay of lab.go, so that the
// catalogue the lab imports (p6-catalog 13.2) is judged by the same registry the fixture was made against; without this the fixture directory
// could be written but not signed or imported, because the registry that judges it would be one in which no source is announced. labBuild is
// a constant, so a release binary keeps neither the branch nor the overlay (release.go; TestLoadIsTheEmbeddedRegistryInARelease).
func Load() (*Registry, error) {
	if labBuild {
		return Lab()
	}
	return LoadEmbedded()
}

// LoadEmbedded reads the registry embedded in the binary, whatever the build: the file the project ships, in which a source is fetched only
// after the owner was told. A test that holds the shipped file to its rules (K2) or builds the registry a production panel has reads this, and
// not Load, which a lab build answers with the overlay.
func LoadEmbedded() (*Registry, error) {
	b, err := embedded.ReadFile("sources.yaml")
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	return Parse(b)
}

// Parse reads and validates a registry. Unknown keys are an error, so a typo in a limit cannot silently become the default.
func Parse(b []byte) (*Registry, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	if f.Version != 1 {
		return nil, errors.New("source: unknown registry version")
	}
	r := &Registry{sources: f.Sources, byID: map[string]int{}, modes: f.Modes}
	for i := range r.sources {
		s := &r.sources[i]
		if !idRE.MatchString(s.ID) {
			return nil, fmt.Errorf("source: bad id %q", s.ID)
		}
		if _, dup := r.byID[s.ID]; dup {
			return nil, fmt.Errorf("source: duplicate id %q", s.ID)
		}
		r.byID[s.ID] = i
	}
	// Cuts take what their parent says, so the licence text a person accepts once covers every cut of one project.
	for i := range r.sources {
		s := &r.sources[i]
		if s.Cut == nil {
			continue
		}
		pi, ok := r.byID[s.Cut.From]
		if !ok {
			return nil, fmt.Errorf("source %s: cut from unknown source %q", s.ID, s.Cut.From)
		}
		p := r.sources[pi]
		if p.Cut != nil {
			return nil, fmt.Errorf("source %s: a cut of a cut", s.ID)
		}
		// A cut never states its own licence (5.6 item 2): accepting one licence text accepts every cut of the same file, and
		// a cut with a text of its own could be held or accepted apart from the export its notice and bytes come from.
		if s.Licence != "" || s.LicenceURL != "" || s.LicenceSHA256 != "" || s.Notice != "" {
			return nil, fmt.Errorf("source %s: a cut takes licence, licence_url, licence_sha256 and notice from %s and states none of them", s.ID, s.Cut.From)
		}
		s.Licence, s.LicenceURL, s.LicenceSHA256, s.Notice = p.Licence, p.LicenceURL, p.LicenceSHA256, p.Notice
	}
	for i := range r.sources {
		s := &r.sources[i]
		if s.Period == 0 {
			s.Period = Duration(DefaultPeriod)
		}
		if s.MaxAge == 0 {
			s.MaxAge = Duration(DefaultMaxAge)
		}
		if err := validate(s, r); err != nil {
			return nil, fmt.Errorf("source %s: %w", s.ID, err)
		}
	}
	for k, ids := range r.modes {
		if !modeRE.MatchString(string(k)) {
			return nil, fmt.Errorf("source: bad mode key %q", k)
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("source: mode %s has no source", k)
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if _, ok := r.byID[id]; !ok {
				return nil, fmt.Errorf("source: mode %s names unknown source %q", k, id)
			}
			if seen[id] {
				return nil, fmt.Errorf("source: mode %s names %q twice", k, id)
			}
			seen[id] = true
			if c := r.sources[r.byID[id]].Class; c != ClassFilters && c != ClassServices {
				return nil, fmt.Errorf("source: mode %s names %q of class %s", k, id, c)
			}
		}
		r.order = append(r.order, k)
	}
	sort.Slice(r.order, func(i, j int) bool { return r.order[i] < r.order[j] })
	if err := r.checkProviders(); err != nil {
		return nil, err
	}
	return r, nil
}

func validate(s *Source, r *Registry) error {
	switch s.Class {
	case ClassFilters, ClassServices, ClassGeoIP:
	default:
		return fmt.Errorf("bad class %q", s.Class)
	}
	switch s.Format {
	case FormatDomains, FormatHosts, FormatAdblockDNS, FormatGeositePlan, FormatMMDB, FormatBase:
	default:
		return fmt.Errorf("bad format %q", s.Format)
	}
	if !AllowedLicence(s.Licence) {
		return fmt.Errorf("licence %q is not allowed (5.1)", s.Licence)
	}
	if s.Licence == LicenceOwn && s.ID != "base" && (s.Cut == nil || s.Cut.From != "base") {
		return errors.New("only the base and its cuts carry the licence own")
	}
	if strings.TrimSpace(s.Notice) == "" || len(s.Notice) > 1024 || !printable(s.Notice) {
		return errors.New("notice is empty, long or not printable")
	}
	if s.Period.Std() < time.Hour || s.MaxAge.Std() < time.Hour {
		return errors.New("period and max_age are at least one hour")
	}

	if s.Provider != "" && (!providerRE.MatchString(s.Provider) || len(s.URLs) == 0) {
		return errors.New("a provider is a short word, on a source with a URL")
	}
	if s.MaxParts != 0 {
		if err := validParts(s); err != nil {
			return err
		}
	}

	switch {
	case s.Cut != nil:
		if len(s.URLs) != 0 || s.ChecksumURL != "" {
			return errors.New("a cut has no files of its own")
		}
		parent := r.sources[r.byID[s.Cut.From]]
		switch {
		case s.Cut.From == "base":
			if !fileRE.MatchString(s.Cut.File) || s.Cut.List != "" {
				return errors.New("a cut of base names a file")
			}
			if s.Class != ClassServices {
				return errors.New("a cut of base is of class services: it arrives in the services bundle")
			}
		case parent.Format == FormatGeositePlan:
			if !listRE.MatchString(s.Cut.List) || s.Cut.File != "" {
				return errors.New("a cut of the export names a list")
			}
			if s.Class != parent.Class {
				return errors.New("a cut has the class of its parent")
			}
			if s.Format != FormatGeositePlan {
				return errors.New("a cut of the export keeps its format")
			}
		default:
			return fmt.Errorf("source %s cannot be cut", s.Cut.From)
		}
	case s.ID == "base":
		if s.Class != ClassServices || s.Format != FormatBase || len(s.URLs) != 0 {
			return errors.New("base is a services source of a bundle and has no URL")
		}
	default:
		if len(s.URLs) == 0 {
			return errors.New("no URL")
		}
		for _, u := range s.URLs {
			if err := validURL(u); err != nil {
				return err
			}
		}
		if s.ChecksumURL != "" {
			if err := validURL(s.ChecksumURL); err != nil {
				return err
			}
		}
	}
	if s.LicenceURL != "" {
		if err := validURL(s.LicenceURL); err != nil {
			return err
		}
	} else if s.Licence != LicenceOwn {
		return errors.New("no licence_url")
	}
	if s.Announced != "" {
		if _, err := time.Parse("2006-01-02", s.Announced); err != nil {
			return errors.New("announced is not a date")
		}
		// A hash that was never read cannot hold a first revision, so it may be empty only while the source is not
		// announced. The real data run pins its hashes apart from the file (17.7.1): announcing here is a later, manual step.
		if s.Licence != LicenceOwn && !hashRE.MatchString(s.LicenceSHA256) {
			return errors.New("announced source without licence_sha256")
		}
	}
	if s.LicenceSHA256 != "" && !hashRE.MatchString(s.LicenceSHA256) {
		return errors.New("licence_sha256 is not 64 hex digits")
	}

	ceiling := int64(MaxBytesCeiling)
	if s.ID == "hagezi-nrd" {
		ceiling = MaxBytesNRD
	}
	if s.MaxBytes <= 0 || s.MaxBytes > ceiling {
		return fmt.Errorf("max_bytes %d is outside 1..%d", s.MaxBytes, ceiling)
	}

	if s.Format.IsList() {
		if len(s.ExpectModes) == 0 {
			if s.Expect.Min < 0 || s.Expect.Max <= 0 || s.Expect.Min >= s.Expect.Max {
				return errors.New("expect needs 0 <= min < max")
			}
		} else if s.Expect != (Expect{}) {
			return errors.New("expect and expect_modes together")
		}
		for m, e := range s.ExpectModes {
			if e.Min < 0 || e.Max <= 0 || e.Min >= e.Max {
				return fmt.Errorf("expect_modes %s needs 0 <= min < max", m)
			}
		}
		if s.Match != MatchSuffix && s.Match != MatchExact && s.Format != FormatGeositePlan {
			return errors.New("match is suffix or exact")
		}
	}
	if s.Format == FormatMMDB && len(s.ExpectModes) == 0 {
		return errors.New("a GeoIP source states the Iranian totals it expects")
	}
	if s.AnySuffixOK && (s.Cut == nil || s.Cut.From != "base") {
		return errors.New("any_suffix_ok belongs to an own file only (5.1)")
	}
	if s.Limits.RemovedPct < 0 || s.Limits.RemovedPct > 30 || s.Limits.AddedPct < 0 || s.Limits.AddedPct > 30 {
		return errors.New("limits may only tighten the 30% rule")
	}
	switch s.Header.DateForm {
	case "", "hagezi", "rfc3339":
	default:
		return fmt.Errorf("unknown date_form %q", s.Header.DateForm)
	}
	if len(s.Header.Required) > 8 {
		return errors.New("too many required header keys")
	}
	for _, k := range s.Header.Required {
		if k == "" || len(k) > 64 || !printable(k) {
			return errors.New("bad required header key")
		}
	}
	if (hasKey(s.Header.Required, "Version") || hasKey(s.Header.Required, "Last modified")) && s.Header.DateForm == "" {
		return errors.New("a source with Version or Last modified names its date_form")
	}
	return nil
}

func hasKey(l []string, k string) bool {
	for _, v := range l {
		if v == k {
			return true
		}
	}
	return false
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validURL accepts an https URL on a named host: no credentials, no port, no IP literal, no query or fragment. The month
// placeholder of the GeoIP files is the one template.
func validURL(raw string) error {
	if len(raw) > 512 || !printable(raw) {
		return errors.New("bad URL")
	}
	u, err := url.Parse(strings.ReplaceAll(raw, monthHole, "2000-01"))
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return fmt.Errorf("URL %q is not a plain https URL", raw)
	}
	h := u.Hostname()
	if h == "" || h != strings.ToLower(h) || !strings.Contains(h, ".") {
		return fmt.Errorf("URL %q has no usable host", raw)
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return fmt.Errorf("URL %q names an address", raw)
	}
	return nil
}

// Offline reports that the panel must not schedule fetches from this registry (see the field). Whoever wires a fetch function for the
// engine asks it; the importer and `ctrlz-release catalog fixture`, which go through a fake client, do not.
func (r *Registry) Offline() bool { return r.offline }

// MarkOffline marks the registry as one the panel never fetches from. The lab overlay calls it; a test of the wiring uses it to stand
// for a lab registry in a build without the lab tag.
func (r *Registry) MarkOffline() { r.offline = true }

// Sources returns every source in registry order.
func (r *Registry) Sources() []Source { return append([]Source(nil), r.sources...) }

// Get returns a source by id.
func (r *Registry) Get(id string) (Source, bool) {
	i, ok := r.byID[id]
	if !ok {
		return Source{}, false
	}
	return r.sources[i], true
}

// Mode is one filter mode and the sources that feed it.
type Mode struct {
	Key     ModeKey
	Sources []string
}

// Modes returns every mode in key order.
func (r *Registry) Modes() []Mode {
	out := make([]Mode, 0, len(r.order))
	for _, k := range r.order {
		out = append(out, Mode{Key: k, Sources: append([]string(nil), r.modes[k]...)})
	}
	return out
}

// SourcesOf returns the sources of one mode.
func (r *Registry) SourcesOf(k ModeKey) []string { return append([]string(nil), r.modes[k]...) }

// Hosts returns the closed list of hosts the fetch client may ask for a class: every URL host of its sources, their licence
// and checksum hosts, and the redirect host of GitHub releases where one is used (5.1). Sorted, without duplicates.
func (r *Registry) Hosts(c Class) []string {
	set := map[string]bool{}
	add := func(raw string) {
		if raw == "" {
			return
		}
		u, err := url.Parse(strings.ReplaceAll(raw, monthHole, "2000-01"))
		if err != nil {
			return
		}
		set[u.Hostname()] = true
		if u.Hostname() == "github.com" {
			set[releaseHost] = true
		}
	}
	for i := range r.sources {
		s := &r.sources[i]
		if s.Class != c {
			continue
		}
		for _, u := range s.URLs {
			add(u)
		}
		add(s.ChecksumURL)
		add(s.LicenceURL)
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// MonthURL renders a GeoIP URL for the month of t in UTC. A URL without the placeholder is returned as it is.
func MonthURL(raw string, t time.Time) string {
	return strings.ReplaceAll(raw, monthHole, t.UTC().Format("2006-01"))
}

// LicenceHash decodes licence_sha256 (32 bytes, as a slice: the by-value lint refuses a fixed array in a signature), or reports
// that the registry does not hold one yet.
func (s *Source) LicenceHash() ([]byte, bool) {
	if s.LicenceSHA256 == "" {
		return nil, false
	}
	b, err := hex.DecodeString(s.LicenceSHA256)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

// NearMax reports whether n is above 80% of the hard stop of an expectation (7 item 3: the source list marks such a mode).
func (e Expect) NearMax(n int64) bool { return e.Max > 0 && n*5 > e.Max*4 }

// Contains reports whether n lies in [Min, Max].
func (e Expect) Contains(n int64) bool { return n >= e.Min && n <= e.Max }

// Dir is the name of the directory a fetched source's files go to, in the directory of 6.1 and in a bundle. The id has at most
// one "/" (the id grammar), and the separator is replaced by "~", which no id may hold, so two ids never share a directory and the
// name is one path element that fs.ValidPath accepts.
func (s *Source) Dir() string { return strings.ReplaceAll(s.ID, "/", "~") }
