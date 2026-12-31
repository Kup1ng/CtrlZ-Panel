// Package check holds the checks of p6-catalog.md 8.7 (the lines S1 to S11 of the service gate), 9.1 (the never-proxied
// list: how an import becomes rows, the ranks against services, the held-out sample) and 7 (New Domains), written as pure
// functions over lists that are already parsed. They read no file, no database and no clock; the gate command, the build and
// the release feed them what they hold.
//
// Names are canonical presentation strings here (lower case ASCII, punycode, no trailing dot): every list was parsed by
// names.ParseUser before it reached this package, and a check that wants to be sure calls Canonical.
package check

import (
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// Canonical returns the canonical form of a name typed by a person or read from a file, and false when it is not one.
func Canonical(s string) (string, bool) {
	n, err := names.ParseUser(s)
	if err != nil {
		return "", false
	}
	return n.String(), true
}

// IsCanonical reports whether s is already in the form Canonical returns.
func IsCanonical(s string) bool {
	c, ok := Canonical(s)
	return ok && c == s
}

// LabelCount is the number of labels of a canonical name.
func LabelCount(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, ".") + 1
}

// The two top-level domains of Iran (9.1 item 2). The second is "ایران" in punycode.
const (
	tldIR   = "ir"
	tldIran = "xn--mgba3a4f16a"
)

// UnderIR reports whether a name is under .ir or .ایران, or is one of them.
func UnderIR(s string) bool {
	return s == tldIR || s == tldIran || strings.HasSuffix(s, "."+tldIR) || strings.HasSuffix(s, "."+tldIran)
}

// Under reports whether a is b or lies under b.
func Under(a, b string) bool { return a == b || strings.HasSuffix(a, "."+b) }

// forEachSuffix calls f with s and each parent of it, longest first, until f returns true.
func forEachSuffix(s string, f func(string) bool) bool {
	for {
		if s == "" {
			return false
		}
		if f(s) {
			return true
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
	}
}

// IsIP reports whether s is an IP address, in any spelling netip reads.
func IsIP(s string) bool {
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

// IsPublicSuffix reports whether the name is itself a public suffix of either section of the list (ICANN or private), which
// is what 8.2 item 3 and S3 refuse in a service. A name with an unknown last label is not one unless it has a single label:
// the list's default rule makes every last label a suffix.
func IsPublicSuffix(s string) bool {
	suf, _ := publicsuffix.PublicSuffix(s)
	return suf == s
}

// IsICANNSuffix reports whether the name is a public suffix of the ICANN section (the rule of 15.1 for list rows).
func IsICANNSuffix(s string) bool {
	suf, icann := publicsuffix.PublicSuffix(s)
	return suf == s && icann
}

// RegistrableName is the name a person registers: one label under the public suffix of the ICANN section, so it is what a list of newly
// registered domains carries when a name changes owner (7 item 6). False for a name that is itself such a suffix. A private suffix
// (cloudfront.net) is somebody's own registered domain, so the walk goes on up to the ICANN one under it.
func RegistrableName(s string) (string, bool) {
	suf, icann := publicsuffix.PublicSuffix(s)
	for !icann {
		i := strings.IndexByte(suf, '.')
		if i < 0 {
			break // a top level domain the list does not know
		}
		suf, icann = publicsuffix.PublicSuffix(suf[i+1:])
	}
	if len(s) <= len(suf) {
		return "", false
	}
	return s[strings.LastIndexByte(s[:len(s)-len(suf)-1], '.')+1:], true
}

// Set is a set of names with the three relations the lists use: a name is in it, under a member, or has a member under it.
type Set struct {
	m   map[string]struct{}
	anc map[string]struct{} // every proper parent of a member
}

// NewSet builds a set. The names must be canonical; a caller that is not sure calls Canonical first.
func NewSet(list ...string) *Set {
	s := &Set{m: make(map[string]struct{}, len(list)), anc: map[string]struct{}{}}
	for _, n := range list {
		s.Add(n)
	}
	return s
}

// Add inserts a name.
func (s *Set) Add(n string) {
	if _, ok := s.m[n]; ok {
		return
	}
	s.m[n] = struct{}{}
	first := true
	forEachSuffix(n, func(p string) bool {
		if !first {
			s.anc[p] = struct{}{}
		}
		first = false
		return false
	})
}

// Len is the number of members.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.m)
}

// Has reports whether n is a member.
func (s *Set) Has(n string) bool {
	if s == nil {
		return false
	}
	_, ok := s.m[n]
	return ok
}

// Covers reports whether n is a member or lies under one: what a suffix entry of the set would match.
func (s *Set) Covers(n string) bool {
	if s == nil {
		return false
	}
	return forEachSuffix(n, func(p string) bool { _, ok := s.m[p]; return ok })
}

// HasBelow reports whether a member lies under n, or is n.
func (s *Set) HasBelow(n string) bool {
	if s == nil {
		return false
	}
	if _, ok := s.m[n]; ok {
		return true
	}
	_, ok := s.anc[n]
	return ok
}

// Related reports whether n is equal to, under or above a member, the relation of 9.1 item 3 and of the protected names of
// 9.2.
func (s *Set) Related(n string) bool { return s.Covers(n) || s.HasBelow(n) }

// Names returns the members, unordered.
func (s *Set) Names() []string {
	out := make([]string, 0, s.Len())
	if s == nil {
		return out
	}
	for n := range s.m {
		out = append(out, n)
	}
	return out
}
