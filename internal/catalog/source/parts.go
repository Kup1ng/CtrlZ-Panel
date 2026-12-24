package source

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// A project that outgrows its host's file size limit splits a list into numbered files and publishes their names in a manifest
// beside them (phishing-database, at 10 MiB a part, so one more part can appear any day). Such a source has the manifest as its
// one URL and MaxParts set. Everything else about it is that of a source of one list: the fetch function joins the parts into
// the one file of its directory, so the importer, a bundle and a revision know nothing of parts.

const (
	// manifestSuffix is how a manifest is named: "<list>.manifest.txt", with the parts "<list><n>.txt" beside it.
	manifestSuffix = ".manifest.txt"
	// maxPartsCeiling bounds what a registry entry may allow.
	maxPartsCeiling = 16
)

// PartStem is a part's name without its number and ".txt".
func (s *Source) PartStem() string { return strings.TrimSuffix(path.Base(s.URLs[0]), manifestSuffix) }

// PartName is the name of the n-th part of a split list, n from 1. The names are built from the registry's URL and a number, so
// that no text of a manifest ever names what is asked for.
func (s *Source) PartName(n int) string { return s.PartStem() + strconv.Itoa(n) + ".txt" }

// PartURL is the address of the n-th part: beside the manifest, on the same host.
func (s *Source) PartURL(n int) string {
	u := s.URLs[0]
	return u[:strings.LastIndexByte(u, '/')+1] + s.PartName(n)
}

// validParts holds a split list to what joining its parts needs: line formats only, since a part that begins with its own
// header would be read as entries, and one manifest URL.
func validParts(s *Source) error {
	switch {
	case s.MaxParts < 1 || s.MaxParts > maxPartsCeiling:
		return fmt.Errorf("max_parts %d is outside 1..%d", s.MaxParts, maxPartsCeiling)
	case len(s.URLs) != 1:
		return errors.New("a split list has one URL, its manifest")
	case s.Format != FormatDomains && s.Format != FormatHosts:
		return errors.New("only a list of names or hosts lines can be split")
	case s.ChecksumURL != "" || len(s.Header.Required) != 0:
		return errors.New("a split list has no checksum_url and requires no header")
	}
	name := path.Base(s.URLs[0])
	if !strings.HasSuffix(name, manifestSuffix) || name == manifestSuffix {
		return errors.New("the URL of a split list is <list>.manifest.txt")
	}
	return nil
}

// checkProviders holds every host to one provider: a host asked both with and without its provider would be asked from two
// queues at once, which is what the grouping is there to stop.
func (r *Registry) checkProviders() error {
	of := map[string]string{}
	for i := range r.sources {
		s := &r.sources[i]
		for _, raw := range s.URLs {
			u, err := url.Parse(strings.ReplaceAll(raw, monthHole, "2000-01"))
			if err != nil {
				return fmt.Errorf("source %s: bad URL", s.ID)
			}
			if have, seen := of[u.Hostname()]; seen && have != s.Provider {
				return fmt.Errorf("source %s: its host is asked by a source of another provider", s.ID)
			}
			of[u.Hostname()] = s.Provider
		}
	}
	return nil
}

// Providers maps each host of a source with a provider to that provider: the hosts the fetch function asks one at a time
// together. A host that is not in it is a provider of its own.
func (r *Registry) Providers() map[string]string {
	out := map[string]string{}
	for i := range r.sources {
		s := &r.sources[i]
		if s.Provider == "" {
			continue
		}
		for _, raw := range s.URLs {
			if u, err := url.Parse(strings.ReplaceAll(raw, monthHole, "2000-01")); err == nil {
				out[u.Hostname()] = s.Provider
			}
		}
	}
	return out
}
