//go:build ctrlz_lab

package source

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"path"
)

// The lab overlay of the registry (p6-catalog 13.2). The VM lab of p6-ops 11.6 has no route out and may not fetch a real list, so its release
// carries a catalogue made from committed fixtures. The registry decides which sources the importer accepts (D42), so the fixtures cannot be
// slipped in beside it: the lab build gets a registry of its own, derived from the embedded one, in which the sources that have a fixture
// point at a host that does not exist and carry the hash of the fixture licence. This file is built only with the ctrlz_lab tag; release.go
// is its twin, and a release binary holds neither the host name nor the licence text (TestReleaseRegistryHasNoLabSource).

// labBuild: see release.go.
const labBuild = true

// LabHost is the host of every URL of the lab overlay. The top-level domain `.invalid` is reserved (RFC 6761) and never resolves, so a lab
// panel that tried to fetch one of these URLs would fail at the resolver and not reach a real server. A lab fetch never happens: the lab
// takes its catalogue from bundles, and the fake client of `ctrlz-release catalog fixture` answers these URLs from memory.
const LabHost = "fixture.ctrlz.invalid"

// labAnnounced is the date the overlay puts in `announced`. No owner was told anything: nothing is downloaded, and the date only lets the
// fetch function see the source (Fetchable), which the offline fixture needs.
const labAnnounced = "2000-01-01"

// labLeft is the one source of the registry the overlay does not announce. hagezi-nrd has two time windows over four files and counts in
// the millions (expect_modes), which a fixture of a few names cannot stand for without a model of its own; its filters stay unavailable in
// the lab, as an unannounced source does everywhere.
const labLeft = "hagezi-nrd"

//go:embed labdata
var labData embed.FS

// LabData is the committed fixture data of the lab: the licence text and the three GeoIP files.
func LabData() fs.FS {
	sub, err := fs.Sub(labData, "labdata")
	if err != nil {
		// The directory is embedded at build time, so this cannot happen; an empty FS fails every read with a clear error.
		return embed.FS{}
	}
	return sub
}

// LabLicence returns the fixture licence text every source of the overlay names.
func LabLicence() []byte {
	b, err := fs.ReadFile(LabData(), "licence.txt")
	if err != nil {
		return nil
	}
	return b
}

// Lab returns the registry of a lab build: the embedded registry with the fixture sources announced and pointed at LabHost. It starts from
// LoadEmbedded and not from Load, which answers with this registry in a lab build.
//
// hagezi-nrd is left unannounced, with the registry's own URLs. What it changes of every other source that is online: every URL, the checksum URL and the licence URL (to LabHost, keeping the
// name of the file, which the checksum rule and the GeoIP month placeholder need), `announced`, `licence_sha256` (of LabLicence), and the
// lowest count the first revision must have (1, because a fixture holds a dozen names and not the thousands of a list; the highest stays).
// Its cuts follow their parent. Nothing else changes: formats, headers, limits and modes are the product's own, so the importer judges a
// fixture by the rules it judges a real list by.
func Lab() (*Registry, error) {
	r, err := LoadEmbedded()
	if err != nil {
		return nil, err
	}
	return overlay(r)
}

// overlay turns r, which it changes, into the lab registry. It is apart from Lab so that a test can give it a registry that is already
// announced, a state the shipped file reaches later.
func overlay(r *Registry) (*Registry, error) {
	sum := sha256.Sum256(LabLicence())
	hash := hex.EncodeToString(sum[:])
	for i := range r.sources {
		s := &r.sources[i]
		if s.ID == labLeft {
			// Whatever the file says of it: once the shipped registry announces it, a lab that kept that would fetch its four files
			// from fixtures that hold one and the same names, which the importer refuses as an overlap.
			s.Announced, s.LicenceSHA256 = "", ""
			continue
		}
		if s.Cut != nil || !s.Online() {
			continue
		}
		for j, u := range s.URLs {
			s.URLs[j] = labURL(s, u)
		}
		if s.ChecksumURL != "" {
			s.ChecksumURL = labURL(s, s.ChecksumURL)
		}
		s.LicenceURL = "https://" + LabHost + "/licence.txt"
		// Every source of the lab has the one fixture host, so no two providers can be told apart there, and there is nobody to spare.
		s.Provider = ""
		s.LicenceSHA256 = hash
		s.Announced = labAnnounced
	}
	for i := range r.sources {
		s := &r.sources[i]
		if s.Cut != nil {
			// A cut states no licence of its own; it reads its parent's again, now that the parent's changed (Parse did this once).
			p := r.sources[r.byID[s.Cut.From]]
			s.Licence, s.LicenceURL, s.LicenceSHA256, s.Notice = p.Licence, p.LicenceURL, p.LicenceSHA256, p.Notice
		}
		if s.ID != labLeft {
			s.Expect.Min = min(s.Expect.Min, 1)
			for k, e := range s.ExpectModes {
				e.Min = min(e.Min, 1)
				s.ExpectModes[k] = e
			}
		}
	}
	// The loosened ranges and the new URLs go through the same checks as the real file's, so an overlay that breaks a rule of 5.1 is refused
	// here, at the start of the lab, and not found by a source that fails in the middle of a run.
	for i := range r.sources {
		if err := validate(&r.sources[i], r); err != nil {
			return nil, err
		}
	}
	// The sources are announced only so that the importer and the fixture can read them (Fetchable). A lab panel takes its catalogue from
	// bundles, so the engine must register no fetch function on this registry (fetcher.Register).
	r.MarkOffline()
	return r, nil
}

// labURL moves one URL of a source to LabHost, under the directory of the source and with the file name it had. The month placeholder of a
// GeoIP file is part of that name and stays.
func labURL(s *Source, raw string) string {
	return "https://" + LabHost + "/" + s.Dir() + "/" + path.Base(raw)
}
