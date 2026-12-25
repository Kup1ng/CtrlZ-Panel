package audit

import "testing"

// A release name is dotted decimal of two or three parts of at most three digits; the closed type keeps a phone number, a path or a word out
// of a row that is kept for good. Mutation: dropping the three-digit bound lets a twelve-digit manifest version in as a name.
func TestReleaseName(t *testing.T) {
	for _, ok := range []string{"26.12.0", "26.1", "1.2.3", "999.999.999"} {
		if r, good := ParseReleaseName(ok); !good || r != ReleaseName(ok) || !r.Valid() {
			t.Errorf("%q is refused", ok)
		}
	}
	for _, bad := range []string{"", "26", "26.12.0.1", "26..0", ".26.1", "26.12.", "1234.1", "+989121234567", "202612061200.1", "v26.12.0", "26.12.0-rc1", "none"} {
		r, good := ParseReleaseName(bad)
		if good || r != ReleaseNameNone {
			t.Errorf("%q is accepted as %q", bad, r)
		}
	}
	if !ReleaseNameNone.Valid() || ReleaseName("26.12.0.1").Valid() {
		t.Error("Valid does not follow the grammar")
	}
}
