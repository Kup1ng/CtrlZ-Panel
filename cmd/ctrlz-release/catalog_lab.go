//go:build ctrlz_lab

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/basegen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/offline"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// `catalog fixture` (p6-catalog 13.2): the lab's catalogue. The VM lab has no route out and may not fetch a real list, so this command writes the
// directory of 6.1 from content it makes itself. It does not write the files by hand: it runs the same fetch functions as `catalog fetch`
// (offline.Fetch) against a client that answers from memory, so the sources.json, the hashes, the gzip and the check of the directory are the
// product's own, and a fixture directory can differ from a real one only in what the lists say.
//
// The lists say documentation names only (example.com, example.net, example.org): no line of a real list is here, and nothing a lab test
// blocks could be a name somebody uses. The registry it runs against is source.Lab, whose URLs point at a host that never resolves.

// labList is how many names one list of the fixture holds. A dozen is enough to show a filter at work, and small enough that a lab import
// is a matter of seconds.
const labList = 12

// Floors of the base: S11 of 8.7 applies to a lab panel too (the importer's Lab switch is not set by the worker), so the fixture base carries
// a few more than the floor of each list, and a test holds it to the real floors.
const (
	labNoRedirect = check.FloorNoRedirect + 100
	labProtected  = check.FloorProtected + 20
	labDenylist   = check.FloorDenylist + 10
)

// labWireID is the first wire id of the fixture's services. A panel is installed with the seeded catalogue in its history, and an
// id never names a second slug (S1, 8.1): with 1, 2 and 3 the panel held the fixture's base on every install, raised
// catalog_change_held and built no version. The ids here are far above the seed's and below the admin's (check.FirstAdminID).
const labWireID = 900_001

func catalogFixture(ctx context.Context, args []string, out io.Writer, now time.Time) error {
	fs0 := flags("catalog fixture")
	class := fs0.String("class", "", "")
	dst := fs0.String("out", "", "")
	baseDir := fs0.String("base", "", "")
	seedDir := fs0.String("seed", "", "")
	realSize := fs0.String("real-size", "", "")
	suffix := fs0.String("suffix", "", "")
	const usage = "usage: catalog fixture --class filters|services|geoip --out NEWDIR [--base DIR | --seed DIR (services only)]\n" +
		"       catalog fixture --real-size first|second|held|buildfail --seed DIR --suffix ZONE --out NEWDIR"
	if err := fs0.Parse(args); err != nil || *dst == "" || fs0.NArg() != 0 {
		return errors.New(usage)
	}
	// A base of the real size is a base directory and not a class directory: `catalog fetch --base` is the next step, as on the night.
	if *realSize != "" || *suffix != "" {
		if *realSize == "" || *suffix == "" || *seedDir == "" || *class != "" || *baseDir != "" {
			return errors.New(usage)
		}
		return realSizeBase(basegen.Options{Variant: basegen.Variant(*realSize), Suffix: *suffix, Seed: os.DirFS(*seedDir), Now: now}, *dst, out)
	}
	c, ok := classOf(*class)
	if !ok || (c != source.ClassServices && (*baseDir != "" || *seedDir != "")) || (*baseDir != "" && *seedDir != "") {
		return errors.New(usage)
	}
	reg, err := source.Lab()
	if err != nil {
		return err
	}
	f := offline.Fetch{
		Check:  offline.Check{Class: c, Registry: reg, Now: func() time.Time { return now }},
		Getter: newFixtureGetter(reg, now),
		Out:    *dst,
	}
	if c == source.ClassServices {
		// A base given on the command line replaces the generated one, so a person can try a real base against the fixture lists; it is
		// judged exactly as a generated one is, with the floors on.
		if *baseDir != "" {
			f.Base = os.DirFS(*baseDir)
		} else {
			files := labBaseFiles(now)
			if *seedDir != "" {
				if err := keepSeededNoRedirect(files, os.DirFS(*seedDir)); err != nil {
					return err
				}
			}
			f.Base = memFS(files)
		}
	}
	rep, err := f.Run(ctx)
	if err != nil {
		return err
	}
	printReport(out, rep)
	return nil
}

// realSizeBase writes one base of basegen. It says counts only: the probe service has the slug of a seeded one, and whoever
// needs it reads it from the file.
func realSizeBase(o basegen.Options, dst string, out io.Writer) error {
	made, err := basegen.Build(o)
	if err != nil {
		return err
	}
	b, err := base.Parse(made.Files)
	if err != nil {
		return err
	}
	if err := offline.WriteBaseDir(dst, made.Files); err != nil {
		return err
	}
	fmt.Fprintf(out, "base %s of real size in %s: %d services, %d never-proxied rows\n", o.Variant, dst, len(b.Services), len(b.NoRedirect))
	return nil
}

// fixtureGetter is the fetch client of the fixture: every URL of the lab registry has a body made in memory. A URL that is not one of them is
// a 404, as a real host answers for a file that is not there.
type fixtureGetter struct{ bodies map[string][]byte }

func newFixtureGetter(reg *source.Registry, now time.Time) *fixtureGetter {
	g := &fixtureGetter{bodies: map[string][]byte{}}
	licence := source.LabLicence()
	// The fetcher asks for the month of the panel's clock first and the month before it second; both are served so a clock on the first
	// of a month, or a fetch that falls back, finds the same files.
	months := []time.Time{monthOf(now), monthOf(now).AddDate(0, -1, 0)}
	for _, s := range reg.Sources() {
		if !s.Online() || !s.Fetchable() {
			continue
		}
		g.bodies[s.LicenceURL] = licence
		for i, raw := range s.URLs {
			body := labBody(&s, reg, i, now)
			// A split list is served as its host serves it: the manifest at the source's URL and the one part beside it.
			if s.MaxParts > 0 {
				g.bodies[s.URLs[0]], g.bodies[s.PartURL(1)] = []byte(s.PartName(1)+"\n"), body
				continue
			}
			for _, m := range months {
				g.bodies[source.MonthURL(raw, m)] = body
			}
			if s.ChecksumURL != "" && len(s.URLs) == 1 {
				sum := sha256.Sum256(body)
				g.bodies[s.ChecksumURL] = []byte(hex.EncodeToString(sum[:]) + "  " + path.Base(raw) + "\n")
			}
		}
	}
	return g
}

func monthOf(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// Get answers like a server: the whole body, the Last-Modified the fetcher asked for, and the cap of the request.
func (g *fixtureGetter) Get(ctx context.Context, req fetch.Request, dst io.Writer) (fetch.Response, error) {
	if err := ctx.Err(); err != nil {
		return fetch.Response{}, err
	}
	body, ok := g.bodies[req.URL]
	if !ok {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeRefused, Status: 404}
	}
	if int64(len(body)) > req.MaxBytes {
		return fetch.Response{}, &fetch.Error{Code: fetch.CodeTooLarge}
	}
	if _, err := dst.Write(body); err != nil {
		return fetch.Response{}, err
	}
	return fetch.Response{Status: 200}, nil
}

// labStamp is the date the lists carry as their own: an hour before the clock of the build machine, so it is neither ahead of the panel's
// clock (6.2 refuses a date more than a day ahead) nor older than anything a later bundle could carry.
func labStamp(now time.Time) time.Time { return now.UTC().Add(-time.Hour).Truncate(time.Minute) }

// labSlug turns a registry id into one DNS label's worth of letters, digits and hyphens.
func labSlug(id string) string {
	var b strings.Builder
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// labNames are the names of one source: d00.<id>.example.com and on. The id is in the name so a lab test can tell which list blocked a
// name, and example.com is the documentation domain every name hangs under.
func labNames(id string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("d%02d.%s.example.com", i, labSlug(id))
	}
	return out
}

// labBody is the file a fixture host serves for the i-th URL of a source.
func labBody(s *source.Source, reg *source.Registry, i int, now time.Time) []byte {
	switch s.Format {
	case source.FormatMMDB:
		return labGeoIP(i)
	case source.FormatGeositePlan:
		return geositeBody(s, reg, now)
	}
	return listBody(s, labNames(s.ID, labList), now)
}

// headerLines writes the header block a source's registry entry requires, in the form of its upstream (6.2): the keys, and the date forms
// `hagezi` and `rfc3339`.
func headerLines(s *source.Source, prefix string, entries int, now time.Time) string {
	var b strings.Builder
	st := labStamp(now)
	for _, k := range s.Header.Required {
		var v string
		switch k {
		case "Title":
			v = "Ctrl Z lab fixture"
		case "Last modified":
			if s.Header.DateForm == "hagezi" {
				v = st.Format("2 Jan 2006 15:04") + " UTC"
			} else {
				v = st.Format("2006-01-02T15:04:05.000Z")
			}
		case "Version":
			v = st.Format("2006.0102.1504") + ".1"
		case "Number of entries":
			v = fmt.Sprint(entries)
		default:
			v = "fixture"
		}
		fmt.Fprintf(&b, "%s %s: %s\n", prefix, k, v)
	}
	return b.String()
}

// listBody writes names in the format of the source.
func listBody(s *source.Source, names []string, now time.Time) []byte {
	var b bytes.Buffer
	switch s.Format {
	case source.FormatAdblockDNS:
		b.WriteString("[Adblock Plus 2.0]\n")
		b.WriteString(headerLines(s, "!", len(names), now))
		bar := "||"
		if s.Match == source.MatchExact {
			bar = "|"
		}
		for _, n := range names {
			b.WriteString(bar + n + "^\n")
		}
	case source.FormatHosts:
		b.WriteString(headerLines(s, "#", len(names), now))
		for _, n := range names {
			b.WriteString("0.0.0.0 " + n + "\n")
		}
	default:
		b.WriteString(headerLines(s, "#", len(names), now))
		b.WriteString("\n")
		for _, n := range names {
			b.WriteString(n + "\n")
		}
	}
	return b.Bytes()
}

// geositeBody writes the export of the geosite project with one list for each cut the registry names, in the shape of the upstream (6.2).
func geositeBody(s *source.Source, reg *source.Registry, now time.Time) []byte {
	type cut struct{ id, list string }
	var cuts []cut
	for _, o := range reg.Sources() {
		if o.Cut != nil && o.Cut.From == s.ID && o.Cut.List != "" {
			cuts = append(cuts, cut{o.ID, o.Cut.List})
		}
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].list < cuts[j].list })
	var b bytes.Buffer
	b.WriteString(headerLines(s, "#", len(cuts)*labList, now))
	b.WriteString("lists:\n")
	for _, c := range cuts {
		fmt.Fprintf(&b, "  - name: %s\n    length: %d\n    rules:\n", c.list, labList)
		for _, n := range labNames(c.id, labList) {
			fmt.Fprintf(&b, "      - domain:%s\n", n)
		}
	}
	return b.Bytes()
}

// labGeoIP is the i-th file of the dbip source (city, asn, country), gzipped as the project publishes them. The mmdb bytes are committed in
// internal/catalog/source/labdata (a writer of mmdb files is a test dependency only, so the product does not link one) and the gzip has no
// time in its header, so the same file is the same bytes.
func labGeoIP(i int) []byte {
	name := [...]string{"city.mmdb", "asn.mmdb", "country.mmdb"}[i%3]
	raw, err := fs.ReadFile(source.LabData(), name)
	if err != nil {
		return nil
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return buf.Bytes()
}

// keepSeededNoRedirect adds the never-proxied rows of the seeded catalogue (seed is migrations/seed) to the fixture's list. A panel
// is installed with those rows in force, and a version that keeps under 95% of the rows in force is not released (S11): without
// them the lab panel built no version at all. They are the only names of a fixture that are not documentation names, they are
// in the panel's own migrations already, and they come in only with --seed.
func keepSeededNoRedirect(files base.Files, seed fs.FS) error {
	b, err := fs.ReadFile(seed, "catalog_no_redirect_domain.json")
	if err != nil {
		return fmt.Errorf("catalog fixture: the seed: %w", err)
	}
	var doc struct {
		Rows [][]string `json:"rows"` // pattern, scope
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Rows) == 0 {
		return errors.New("catalog fixture: the seed holds no never-proxied rows")
	}
	list := files[base.FileNoRedirect]
	for _, r := range doc.Rows {
		if len(r) != 2 {
			return errors.New("catalog fixture: a seed row is not a pattern and a scope")
		}
		list = fmt.Appendf(list, "%s %s\n", r[1], r[0])
	}
	files[base.FileNoRedirect] = list
	return nil
}

// labBaseFiles is the base of the fixture services bundle (8.1): three services, the lists the floors of S11 ask for, and the files the
// three own cuts of the registry read. It passes base.Judge with the floors on, which `filters` waits for (6.1).
func labBaseFiles(now time.Time) base.Files {
	day := now.UTC().Format("2006-01-02")
	dom := func(pattern string, kind check.DomainKind) base.Domain {
		return base.Domain{Pattern: pattern, Kind: kind, Source: "ctrlz-lab-fixture", License: "CC0-1.0", Evidence: "fixture",
			Checked: base.Checked{State: check.StateAlive, Date: day}}
	}
	svc := func(slug string, id uint32, cat, en, fa string, iranian bool, domain string) base.Service {
		return base.Service{Slug: slug, WireID: id, Category: cat, NameEN: en, NameFA: fa, Source: "ctrlz-lab-fixture", License: "CC0-1.0",
			Iranian: iranian, Geosite: []string{}, Domains: []base.Domain{dom(domain, check.KindDomain)}, Aliases: []string{}}
	}
	// name_fa needs a Persian letter (8.3).
	services := []base.Service{
		svc("lab-video", labWireID, "video", "Lab Video", "ویدیو آزمایشگاه", false, "lab-video.example.com"),
		svc("lab-chat", labWireID+1, "social", "Lab Chat", "گفتگو آزمایشگاه", false, "lab-chat.example.com"),
		svc("lab-shop-ir", labWireID+2, "shop", "Lab Shop", "فروشگاه آزمایشگاه", true, "lab-shop.example.net"),
	}
	sj, _ := json.MarshalIndent(services, "", " ")

	list := func(header string, n int, line func(i int) string) []byte {
		var b bytes.Buffer
		b.WriteString("# " + header + "\n")
		for i := 0; i < n; i++ {
			b.WriteString(line(i) + "\n")
		}
		return b.Bytes()
	}
	return base.Files{
		base.FileServices:   sj,
		base.FileRewrites:   []byte("[]\n"),
		base.FileNoRedirect: list("Fixture never-proxied rows: documentation names only.", labNoRedirect, func(i int) string { return fmt.Sprintf("domain nr%06d.example.org", i) }),
		base.FileProtected:  list("Fixture protected names.", labProtected, func(i int) string { return fmt.Sprintf("pr%03d.example.net", i) }),
		base.FileDenylist:   list("Fixture infrastructure denylist.", labDenylist, func(i int) string { return fmt.Sprintf("infra%02d.example.net", i) }),
		// The files the cuts own/* read: each needs at least one name, or the first revision of the cut is out of its range (6.3).
		base.FileGovernment: list("Fixture government names.", 3, func(i int) string { return fmt.Sprintf("gov%02d.example.net", i) }),
		base.FileClickbait:  list("Fixture clickbait names.", 3, func(i int) string { return fmt.Sprintf("clickbait%02d.example.com", i) }),
		base.FileDrugs:      list("Fixture drug names.", 3, func(i int) string { return fmt.Sprintf("drugs%02d.example.com", i) }),
	}
}

// memFS is a directory held in memory: the base the command generates, which must not touch the disk (the capability list of this command
// has no directory-making call, and a base that never was a file cannot be changed between the judgement and the copy).
type memFS base.Files

func (m memFS) Open(name string) (fs.File, error) {
	if name == "." {
		return &memDir{m: m}, nil
	}
	b, ok := m[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &memFile{name: name, r: bytes.NewReader(b), size: int64(len(b))}, nil
}

type memFile struct {
	name string
	r    *bytes.Reader
	size int64
}

func (f *memFile) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f *memFile) Close() error               { return nil }
func (f *memFile) Stat() (fs.FileInfo, error) { return memInfo{f.name, f.size, false}, nil }

type memDir struct {
	m    memFS
	read bool
}

func (d *memDir) Read([]byte) (int, error)   { return 0, io.EOF }
func (d *memDir) Close() error               { return nil }
func (d *memDir) Stat() (fs.FileInfo, error) { return memInfo{".", 0, true}, nil }

// ReadDir returns every entry at the first call and none after, which is how a directory read to its end behaves.
func (d *memDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.read {
		return nil, io.EOF
	}
	d.read = true
	names := make([]string, 0, len(d.m))
	for k := range d.m {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]fs.DirEntry, 0, len(names))
	for _, k := range names {
		out = append(out, fs.FileInfoToDirEntry(memInfo{k, int64(len(d.m[k])), false}))
	}
	return out, nil
}

type memInfo struct {
	name string
	size int64
	dir  bool
}

func (i memInfo) Name() string { return i.name }
func (i memInfo) Size() int64  { return i.size }
func (i memInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return i.dir }
func (i memInfo) Sys() any           { return nil }
