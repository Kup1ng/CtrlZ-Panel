package geoipimport

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
)

// FirstRevision is what this panel would decide about the first set of GeoIP files it sees (10.1). The real data run (17.7) is its
// caller, and it runs the importer's own staging and judgement, with no database and no signature.
type FirstRevision struct {
	// CityNodes, ASNNodes and CountryNodes are the sizes of the three search trees; ASNNames the rows of the names file.
	CityNodes, ASNNodes, CountryNodes uint
	ASNNames                          int
	// IRv4 and IRv6 are the Iranian totals the registry's expect_modes are about: IPv4 addresses and IPv6 /64s.
	IRv4, IRv6 uint64
	// Bytes are the decompressed bytes of the three files.
	Bytes int64
	// Built is the date of the Country file.
	Built time.Time
	// Holds are the reasons a panel would hold the set for a person.
	Holds []string
	// Refused is "kind/reason" (closed words) of a structural failure, or the code of a file that could not be staged; empty when
	// the set passes.
	Refused string
	// KnownMismatch are the addresses of the compiled list of 10.1 that the Country file places elsewhere. They are this
	// repository's own constants, so printing them says nothing about the file's content, and they are what a `known` refusal needs.
	KnownMismatch []netip.Addr
}

// JudgeFirst judges the files of the entry e, read from files (the directory the fetch function wrote). work is an empty directory
// of the caller: the decompressed files are written there and removed before the call returns.
func JudgeFirst(ctx context.Context, reg *source.Registry, files fs.FS, e fetcher.Entry, work string, now time.Time) (FirstRevision, error) {
	var out FirstRevision
	s, ok := reg.Get(SourceID)
	if !ok || len(e.Files) != len(kinds()) {
		return out, errors.New("geoipimport: the registry or the entry has no set of three files")
	}
	root, err := os.OpenRoot(work)
	if err != nil {
		return out, wrapf("the work directory cannot be opened", err)
	}
	defer root.Close()
	// judge and stageGzip are the importer's own; an Importer with only the fields they read is enough.
	im := &Importer{src: s, dir: work, now: func() time.Time { return now }, log: slog.New(slog.DiscardHandler), maxFile: maxGzip, names: geoip.WriteNames}
	text, err := readLicence(files, path.Join(s.Dir(), fetcher.LicenceFile))
	if err != nil {
		out.Refused = "licence"
		return out, nil
	}
	tmps := &tmpSet{root: root, names: map[string]bool{}}
	defer tmps.clean()
	set := map[geoip.Kind]staged{}
	for i, k := range kinds() {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		st, err := stageGzip(root, files, path.Join(s.Dir(), e.Files[i].Name), e.Files[i].SHA256, ".mmdb", im.maxFile)
		if err != nil {
			code, known := stageCode(err)
			if !known {
				return out, wrapf("a file cannot be staged", err)
			}
			out.Refused = string(code)
			return out, nil
		}
		tmps.add(st.tmp)
		set[k] = st
		out.Bytes += st.size
	}
	v, err := im.judge(root, tmps, set, snapshot{}, text)
	if err != nil {
		return out, err
	}
	if v.refused != nil {
		out.Refused = string(v.refused.Kind) + "/" + string(v.refused.Reason)
		if v.refused.Reason == geoip.ReasonKnown {
			out.KnownMismatch = knownMismatch(work, set[geoip.KindCountry].tmp, now)
		}
		return out, nil
	}
	c := v.counts
	out.CityNodes, out.ASNNodes, out.CountryNodes, out.ASNNames = c.CityNodes, c.ASNNodes, c.CountryNodes, c.ASNNames
	out.IRv4, out.IRv6, out.Holds, out.Built = c.IRv4, c.IRv6, v.holds, v.epochs[geoip.KindCountry]
	return out, nil
}

// knownMismatch lists every address of 10.1 the staged Country file answers otherwise. The check itself stops at the first; a
// person who fixes the compiled list after the first real file needs them all at once. A file that cannot be opened gives none.
func knownMismatch(dir, name string, now time.Time) []netip.Addr {
	m, err := geoip.OpenChecked(dir, name, geoip.KindCountry, geoip.CheckParams{Now: now})
	if err != nil {
		return nil
	}
	defer func() { _ = m.Close() }()
	var out []netip.Addr
	for _, k := range geoip.Known() {
		var code string
		if res := m.Reader.Lookup(k.Addr); res.Found() {
			// The same field the checked record of 10.1 reads.
			_ = res.DecodePath(&code, "country", "iso_code")
		}
		if code != k.Country {
			out = append(out, k.Addr)
		}
	}
	return out
}
