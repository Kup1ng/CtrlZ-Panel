package release

import (
	"errors"
	"strconv"
	"strings"
)

// ErrNotDottedDecimal is a release name that is not numbers joined by dots (26.12.0).
var ErrNotDottedDecimal = errors.New("release: a release name is dotted decimal, such as 26.12.0")

// ParseVersion reads a dotted decimal release name into its numbers. At least one part, each of one to eighteen digits: a part longer
// than that would not fit a uint64, and a name that long is not a release.
func ParseVersion(s string) ([]uint64, error) {
	if s == "" {
		return nil, ErrNotDottedDecimal
	}
	parts := strings.Split(s, ".")
	out := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > 18 {
			return nil, ErrNotDottedDecimal
		}
		for _, c := range []byte(p) {
			if c < '0' || c > '9' {
				return nil, ErrNotDottedDecimal
			}
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, ErrNotDottedDecimal
		}
		out[i] = n
	}
	return out, nil
}

// MaxNameParts and the rest are the shape of a release name the audit log can keep (internal/auth/audit ReleaseName): two or three numbers
// of up to three digits. A name outside it builds and upgrades, and then release.upgraded is written with from and to "none"; so the
// builder refuses it, and one test holds the two grammars together (C3-R3-8).
const (
	MinNameParts  = 2
	MaxNameParts  = 3
	MaxNameDigits = 3
)

// ValidName says s is a release name the builder accepts and the audit log can record.
func ValidName(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) < MinNameParts || len(parts) > MaxNameParts {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > MaxNameDigits {
			return false
		}
		for _, c := range []byte(p) {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// CompareVersions orders two release names by their numbers, part by part: -1 when a is older, 0 when they are the same release (a
// missing part counts as 0, so 26.12 and 26.12.0 are one), 1 when a is newer. A string comparison would put 10.0.0 before 9.0.0, which
// is why `ctrlz upgrade`, `ctrlz rollback` and the builder's min_from rule all come here (p7-admin-ops 10.9 item 3).
func CompareVersions(a, b string) (int, error) {
	pa, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y uint64
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		switch {
		case x < y:
			return -1, nil
		case x > y:
			return 1, nil
		}
	}
	return 0, nil
}
