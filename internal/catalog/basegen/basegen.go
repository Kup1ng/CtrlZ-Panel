// Package basegen makes a base of the size of the real one out of made-up names (p6-catalog 13.2 item 7). The VM lab rehearses the
// first catalogue night (NR11) with it: the real base is private (D95) and may not reach a runner, and the little base of `catalog
// fixture` says nothing about how long a panel builds the real one or how much memory a node holds it in.
//
// The only real names in what it makes are ones the panel's own migrations already carry in public: the never-proxied rows of the
// seed, which a release has to keep, and the slug and wire id of a few seeded services, which the history of every panel holds.
// Both are read from the seed at run time, so no file of this package names a catalogue entry.
package basegen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

// Variant is one of the four bases of the rehearsal.
type Variant string

const (
	// First is the base of the night itself.
	First Variant = "first"
	// Second is a later, honest base. The panel holds it for a person, who accepts it.
	Second Variant = "second"
	// Held is First with one service more on a wire id of the seed. The release tool has no history and passes it; the panel, whose
	// history gives that id to another slug, holds it (S1).
	Held Variant = "held"
	// BuildFail is Second with such a service. A person who accepts it gets a build that is refused and no version. A service on a
	// name the admin keeps unproxied would not do this: the build drops such a domain by rank (9.1 item 3) and releases.
	BuildFail Variant = "buildfail"
)

// Variants are the four, in the order their bundles are numbered.
func Variants() []Variant { return []Variant{Held, First, Second, BuildFail} }

// The counts of First, read off the real base as numbers only. The rehearsal is worth what they are worth: the time of the build,
// the memory of the programs and the size of the tables follow them.
const (
	Services        = 1016
	Domains         = 3002
	FullDomains     = 143
	MostDomains     = 17 // of one service
	IranianServices = 78
	IranianDomains  = 147
	GeositeNames    = 221
	Aliases         = 13
	NeverProxied    = 129900 // rows of no-redirect.txt, those of the seed among them
	HostRows        = 1410
	FlaggedRows     = 1769
	DenyNames       = 5787
	ProtectedNames  = 155
	DenylistNames   = 59
	ParentNames     = 63
	CommonNames     = 17
	GovernmentNames = 137
	Rewrites        = 197
	youtubeRewrites = 17
)

// What Second changes against First, so that the page of a held base has something to show and S11 (95 percent kept) still passes.
const (
	SecondAdded   = 20
	SecondRemoved = 5
	SecondRows    = 1000
	// The first never-proxied row Second renames. It is past the host and the flagged rows, so their counts stay.
	secondFrom = 10000
)

// The labels under the suffix that the scenario asks for by name: a service's domain, a name of the government list and a row of
// the never-proxied list.
const (
	ProbeLabel      = "svc"
	GovernmentLabel = "gov"
	DirectLabel     = "ok"
)

// The wire ids of the made services. A panel's history holds the seed's ids from 1 up, and an id never names a second slug (S1);
// the admin's start at check.FirstAdminID.
const (
	firstWireID  = 900_001
	secondWireID = 902_001
)

const sourceName, licence = "ctrlz-lab-basegen", "CC0-1.0"

// Options says which base to make.
type Options struct {
	Variant Variant
	// Suffix is the zone the lab's authority serves.
	Suffix string
	// Seed is migrations/seed.
	Seed fs.FS
	// Now dates the domain checks. The files are a function of the options and of this instant's day, and of nothing else.
	Now time.Time
}

// Made is a base and the one thing about it the lab cannot know beforehand.
type Made struct {
	Files base.Files
	// ProbeSlug is the seeded service that holds ProbeLabel.Suffix. A profile can block it before the first catalogue is imported,
	// because profile_services refers to a service that must exist, and before an import only seeded ones do.
	ProbeSlug string
}

// Build makes one variant.
func Build(o Options) (Made, error) {
	switch o.Variant {
	case First, Second, Held, BuildFail:
	default:
		return Made{}, fmt.Errorf("basegen: no variant %q", o.Variant)
	}
	// Under the documentation domains the suffix could meet a made name; under .ir it could not stand on the never-proxied list.
	if !check.IsCanonical(o.Suffix) || check.LabelCount(o.Suffix) < 2 || check.UnderIR(o.Suffix) || check.IsPublicSuffix(o.Suffix) ||
		check.Under(o.Suffix, "example.com") || check.Under(o.Suffix, "example.net") || check.Under(o.Suffix, "example.org") {
		return Made{}, errors.New("basegen: the suffix is not a zone of the lab's own")
	}
	if o.Seed == nil || o.Now.IsZero() {
		return Made{}, errors.New("basegen: the seed and the clock are needed")
	}
	seed, err := readSeed(o.Seed)
	if err != nil {
		return Made{}, err
	}
	services, err := json.MarshalIndent(makeServices(o, seed), "", " ")
	if err != nil {
		return Made{}, fmt.Errorf("basegen: %w", err)
	}
	rewrites, err := json.MarshalIndent(makeRewrites(), "", " ")
	if err != nil {
		return Made{}, fmt.Errorf("basegen: %w", err)
	}
	return Made{ProbeSlug: seed.services[0].slug, Files: base.Files{
		base.FileServices:       services,
		base.FileRewrites:       rewrites,
		base.FileNoRedirect:     makeNoRedirect(o, seed),
		base.FileNoRedirectDeny: numbered("deny%05d.example.net", DenyNames),
		base.FileProtected:      numbered("pr%03d.example.net", ProtectedNames),
		base.FileDenylist:       numbered("infra%02d.example.net", DenylistNames),
		base.FileParents:        numbered("parent%02d.example.org", ParentNames),
		base.FileCommon:         numbered("common%02d.example.org", CommonNames),
		base.FileGovernment:     append(numbered("gov%03d.example.net", GovernmentNames-1), GovernmentLabel+"."+o.Suffix+"\n"...),
		base.FileSentinels:      []byte("sentinels: []\n"),
		base.FileLosses:         []byte("# none\n"),
		// No clickbait.txt and no drugs.txt: the real base has neither, and the filters of the two cuts stay without a source.
	}}, nil
}

func numbered(format string, n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, format+"\n", i)
	}
	return b.Bytes()
}

// maker builds one service after the other with the same date.
type maker struct {
	day        string
	categories []string
}

func (m maker) domain(pattern string, kind check.DomainKind) base.Domain {
	return base.Domain{Pattern: pattern, Kind: kind, Source: sourceName, License: licence, Evidence: "made",
		Checked: base.Checked{State: check.StateAlive, Date: m.day}}
}

// service is a made service with the given domains. n numbers its names; name_fa needs a Persian letter (8.3).
func (m maker) service(slug string, wireID uint32, n int, domains []base.Domain) base.Service {
	return base.Service{Slug: slug, WireID: wireID, Category: m.categories[n%len(m.categories)],
		NameEN: fmt.Sprintf("Made Service %04d", n), NameFA: fmt.Sprintf("خدمت ساختگی %d", n), Source: sourceName, License: licence,
		AllowedRegions: []string{}, Geosite: []string{}, Domains: domains, Aliases: []string{}, SingleReviewed: true}
}

// plain is a service that may be redirected, with count names under example.com.
func (m maker) plain(slug string, wireID uint32, n, count int, stem string) base.Service {
	domains := make([]base.Domain, count)
	for i := range domains {
		domains[i] = m.domain(fmt.Sprintf("%s-%d.example.com", stem, i), check.KindDomain)
	}
	return m.service(slug, wireID, n, domains)
}

// makeServices is services.json. The made services are Iranian first, then the others; the probe service is the last of First.
func makeServices(o Options, seed *seedData) []base.Service {
	m := maker{day: o.Now.UTC().AddDate(0, 0, -1).Format("2006-01-02"), categories: check.Categories()}
	made := Services - 1 // the probe service is seeded
	out := make([]base.Service, 0, Services+SecondAdded+1)
	// How the domains of the others are shared out: three each, one service at the most a service may hold here, and as many with a
	// fourth as make the total.
	others := made - IranianServices
	fourth := Domains - IranianDomains - 3*(others+1) - (MostDomains - 3)
	for i := 0; i < made; i++ {
		slug, wireID := fmt.Sprintf("made-%04d", i+1), uint32(firstWireID+i)
		if i < IranianServices {
			// Two domains each, and one for the last ones, which makes IranianDomains.
			count := 2
			if i >= IranianDomains-IranianServices {
				count = 1
			}
			domains := make([]base.Domain, count)
			for d := range domains {
				domains[d] = m.domain(fmt.Sprintf("ir%04d-%d.example.net", i, d), check.KindDomain)
			}
			s := m.service(slug, wireID, i, domains)
			s.Iranian = true
			out = append(out, s)
			continue
		}
		j := i - IranianServices
		count := 3
		switch {
		case j == 0:
			count = MostDomains
		case j <= fourth:
			count = 4
		}
		s := m.plain(slug, wireID, i, count, fmt.Sprintf("m%04d", i))
		if j < FullDomains {
			s.Domains[count-1].Kind = check.KindFull
		}
		if j < GeositeNames {
			// No geosite export reaches a lab of the first night, as none reaches the owner's server: the build lists these as missing.
			s.Geosite = []string{slug}
		}
		if j >= 1 && j <= Aliases {
			s.Aliases = []string{fmt.Sprintf("made alias %02d", j)}
		}
		out = append(out, s)
	}
	probe := m.service(seed.services[0].slug, seed.services[0].wireID, made, []base.Domain{
		m.domain(ProbeLabel+"."+o.Suffix, check.KindDomain),
		m.domain("probe-0.example.com", check.KindDomain),
		m.domain("probe-1.example.com", check.KindDomain),
	})
	out = append(out, probe)

	if o.Variant == Second || o.Variant == BuildFail {
		// The ones that leave are the last made ones: three plain domains, no list, no alias.
		out = append(out[:made-SecondRemoved], probe)
		for i := 0; i < SecondAdded; i++ {
			out = append(out, m.plain(fmt.Sprintf("made-new-%02d", i+1), uint32(secondWireID+i), Services+i, 3, fmt.Sprintf("n%02d", i)))
		}
	}
	switch o.Variant {
	case Held:
		out = append(out, m.plain("made-held", seed.services[1].wireID, Services, 2, "held"))
	case BuildFail:
		out = append(out, m.plain("made-buildfail", seed.services[2].wireID, Services+SecondAdded, 2, "buildfail"))
	}
	return out
}

// makeNoRedirect is no-redirect.txt: the seed's rows, which a release must keep 95 percent of, the row of the lab's direct name and
// made rows up to NeverProxied.
func makeNoRedirect(o Options, seed *seedData) []byte {
	var b bytes.Buffer
	seedHosts := 0
	for _, r := range seed.rows {
		fmt.Fprintf(&b, "%s %s\n", r.scope, r.pattern)
		if r.scope == string(check.ScopeHost) {
			seedHosts++
		}
	}
	hosts := HostRows - seedHosts
	fmt.Fprintf(&b, "%s %s.%s\n", check.ScopeDomain, DirectLabel, o.Suffix)
	for i := 0; i < NeverProxied-len(seed.rows)-1; i++ {
		stem := "nr"
		if (o.Variant == Second || o.Variant == BuildFail) && i >= secondFrom && i < secondFrom+SecondRows {
			stem = "nx"
		}
		scope, flags := check.ScopeDomain, ""
		switch {
		case i < hosts:
			scope = check.ScopeHost
		case i < hosts+FlaggedRows:
			flags = " filtered-in-iran"
		}
		fmt.Fprintf(&b, "%s %s%06d.example.org%s\n", scope, stem, i, flags)
	}
	return b.Bytes()
}

// makeRewrites is rewrites.json: made names onto the closed list of targets of each kind (9.3).
func makeRewrites() []base.Rewrite {
	out := make([]base.Rewrite, 0, Rewrites)
	add := func(kind base.RewriteKind, targets []string, format string, n int) {
		for i := 0; i < n; i++ {
			out = append(out, base.Rewrite{Kind: kind, Name: fmt.Sprintf(format, i), Target: targets[i%len(targets)]})
		}
	}
	add(base.RewriteSafeSearch, wire.RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH), "safe%03d.example.com", Rewrites-youtubeRewrites)
	add(base.RewriteYouTube, wire.RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_YOUTUBE), "tube%02d.example.com", youtubeRewrites)
	return out
}
