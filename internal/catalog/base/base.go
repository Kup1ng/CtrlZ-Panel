package base

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

// Checked is the last answer of the domain check of 8.5 as the base recorded it.
type Checked struct {
	State check.DomainState `json:"state"`
	// Date is the day of the answer, `2006-01-02`. A base takes a domain whose answer is at most 90 days old (8.1).
	Date string `json:"date"`
}

// Domain is one domain of a service in the base.
type Domain struct {
	Pattern  string           `json:"pattern"`
	Kind     check.DomainKind `json:"kind"`
	Source   string           `json:"source"`
	License  string           `json:"license"`
	Evidence string           `json:"evidence"`
	Checked  Checked          `json:"checked"`
}

// Service is one service of services.json (8.1). The names of the JSON keys are the ones the spec lists.
type Service struct {
	Slug           string   `json:"slug"`
	WireID         uint32   `json:"wire_id"`
	Category       string   `json:"category"`
	NameEN         string   `json:"name_en"`
	NameFA         string   `json:"name_fa"`
	NameFAReviewed bool     `json:"name_fa_reviewed"`
	Source         string   `json:"source"`
	License        string   `json:"license"`
	Risk           bool     `json:"risk"`
	AllowedRegions []string `json:"allowed_regions"`
	Iranian        bool     `json:"iranian"`
	// Geosite lists the names of the geosite lists whose rules are this service's import rows (8.2). An Iranian service has none.
	Geosite        []string `json:"geosite"`
	Domains        []Domain `json:"domains"`
	Aliases        []string `json:"aliases"`
	Logo           string   `json:"logo"`
	SingleReviewed bool     `json:"single_reviewed"`
}

// Check returns the service as the lines of the gate read it: every domain has the origin base, and its state is the recorded
// one (a domain the base never asked about is unknown, which does not count as alive).
func (s Service) Check() check.Service {
	out := check.Service{
		Slug: s.Slug, WireID: s.WireID, Category: s.Category, NameEN: s.NameEN, NameFA: s.NameFA, NameFAReviewed: s.NameFAReviewed,
		Origin: check.OriginBase, Iranian: s.Iranian, SingleReviewed: s.SingleReviewed, Source: s.Source, Licence: s.License,
		Aliases: s.Aliases, Logo: s.Logo,
	}
	for _, d := range s.Domains {
		st := d.Checked.State
		if st == "" {
			st = check.StateUnknown
		}
		out.Domains = append(out.Domains, check.Domain{Pattern: d.Pattern, Kind: d.Kind, Origin: check.OriginBase, State: st})
	}
	return out
}

// NoRedirectRow is one line of no-redirect.txt: a row of the never-proxied list with the flags the research gave it
// (`filtered-in-iran`, ...). Flags never decide anything here; they are for the admin page.
type NoRedirectRow struct {
	Row   check.Row
	Flags []string
}

// Sentinel is one host of sentinels.yaml (6.4 item 1): a name that some filter list would block by mistake and that must stay
// reachable. Filters and Services say who may hold it; any other list or service that would match it loses the entry.
type Sentinel struct {
	Host     string   `yaml:"host"`
	Filters  []string `yaml:"filters"`
	Services []string `yaml:"services"`
}

// RewriteKind is the kind of a row of rewrites.json: the wire kinds of shared SC 4.
type RewriteKind string

const (
	RewriteSafeSearch RewriteKind = "safe_search"
	RewriteYouTube    RewriteKind = "youtube"
)

// Rewrite is one name that answers as a target of the closed list (9.3). The hub and the node refuse a target outside it
// again; the builder is the first of the three.
type Rewrite struct {
	Kind   RewriteKind `json:"kind"`
	Name   string      `json:"name"`
	Target string      `json:"target"`
}

// Base is a parsed base. The name lists keep their lines as written (blank lines and comments go): whether a line is a canonical
// name is a line of the gate, so a base with a bad line is judged and reported, not half read.
type Base struct {
	Services       []Service
	Losses         map[string]string
	NoRedirect     []NoRedirectRow
	NoRedirectDeny []string
	Protected      []string
	Denylist       []string
	Parents        []string
	Common         []string
	Sentinels      []Sentinel
	Rewrites       []Rewrite
	// Files is the raw content, which the cuts `own/<x>` of the registry read (clickbait.txt, drugs.txt, government.txt).
	Files Files
}

// Parse reads the files of a base. It fails on a file that is not in the shape of 8.1; it does not judge the content.
func Parse(f Files) (*Base, error) {
	b := &Base{Files: f, Losses: map[string]string{}}
	raw, ok := f[FileServices]
	if !ok {
		return nil, refuse("%s is missing", FileServices)
	}
	if err := decodeStrict(raw, &b.Services); err != nil {
		return nil, refuse("%s: %v", FileServices, err)
	}
	if rw, ok := f[FileRewrites]; ok && len(bytes.TrimSpace(rw)) > 0 {
		if err := decodeStrict(rw, &b.Rewrites); err != nil {
			return nil, refuse("%s: %v", FileRewrites, err)
		}
	}
	if y, ok := f[FileSentinels]; ok && len(bytes.TrimSpace(y)) > 0 {
		var doc struct {
			Sentinels []Sentinel `yaml:"sentinels"`
		}
		dec := yaml.NewDecoder(bytes.NewReader(y))
		dec.KnownFields(true)
		if err := dec.Decode(&doc); err != nil && !errorsIsEOF(err) {
			return nil, refuse("%s: %v", FileSentinels, err)
		}
		b.Sentinels = doc.Sentinels
	}
	var err error
	if b.NoRedirectDeny, err = lines(f, FileNoRedirectDeny); err != nil {
		return nil, err
	}
	if b.Protected, err = lines(f, FileProtected); err != nil {
		return nil, err
	}
	if b.Denylist, err = lines(f, FileDenylist); err != nil {
		return nil, err
	}
	if b.Parents, err = lines(f, FileParents); err != nil {
		return nil, err
	}
	if b.Common, err = lines(f, FileCommon); err != nil {
		return nil, err
	}
	lossLines, err := lines(f, FileLosses)
	if err != nil {
		return nil, err
	}
	for i, l := range lossLines {
		slug, why, _ := strings.Cut(l, " ")
		if _, dup := b.Losses[slug]; dup {
			return nil, refuse("%s: %q twice (line %d)", FileLosses, slug, i+1)
		}
		b.Losses[slug] = strings.TrimSpace(why)
	}
	nrLines, err := lines(f, FileNoRedirect)
	if err != nil {
		return nil, err
	}
	for i, l := range nrLines {
		fields := strings.Fields(l)
		if len(fields) < 2 || len(fields) > 3 {
			return nil, refuse("%s: line %d is not `scope pattern [flags]`", FileNoRedirect, i+1)
		}
		sc := check.Scope(fields[0])
		if sc != check.ScopeDomain && sc != check.ScopeHost {
			return nil, refuse("%s: line %d has scope %q", FileNoRedirect, i+1, fields[0])
		}
		row := NoRedirectRow{Row: check.Row{Pattern: fields[1], Scope: sc, Origin: check.OriginBase}}
		if len(fields) == 3 {
			row.Flags = strings.Split(fields[2], ",")
		}
		b.NoRedirect = append(b.NoRedirect, row)
	}
	return b, nil
}

func errorsIsEOF(err error) bool { return err == io.EOF }

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// lines returns the content lines of a list file: blank lines and `#` comments are skipped, and a trailing comment is cut.
func lines(f Files, name string) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(f[name]))
	// A line is a name or a short row; a longer one is not a list file, and a scanner that stops there reports it.
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l != "" {
			out = append(out, l)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, refuse("%s: a line is longer than 4096 bytes", name)
	}
	return out, nil
}

// parseDay reads the `date` of a Checked.
func parseDay(s string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}
