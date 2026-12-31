package release

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
)

// TestCompareVersions orders by numbers. Mutation: compare the strings and 10.0.0 sorts below 9.0.0 (the second row fails).
func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"26.12.0", "26.12.0", 0},
		{"10.0.0", "9.0.0", 1},
		{"9.0.0", "10.0.0", -1},
		{"26.12", "26.12.0", 0},
		{"26.12.1", "26.12", 1},
		{"26.2.0", "26.12.0", -1},
		{"1", "0.9", 1},
		{"026.12.0", "26.12.0", 0},
	} {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "26..0", "26.x", "v26.1", "26.1.", ".1", "1.-2", "1234567890123456789.1", "26.12.0-rc1"} {
		if _, err := CompareVersions(bad, "1.0.0"); err == nil {
			t.Errorf("%q must not parse", bad)
		}
		if _, err := CompareVersions("1.0.0", bad); err == nil {
			t.Errorf("%q must not parse as the second name", bad)
		}
	}
}

// TestBuildRefusesMinFromAboveRelease holds the builder's rule. Mutation: drop the compare in check() and the first case passes.
func TestBuildRefusesMinFromAboveRelease(t *testing.T) {
	ok := ReleaseInfo{Release: "26.12.0", MinFrom: "26.11.0", MinFreeGiB: 10}
	if err := ok.check(); err != nil {
		t.Fatalf("a min_from below the release: %v", err)
	}
	same := ok
	same.MinFrom = "26.12.0"
	if err := same.check(); err != nil {
		t.Fatalf("a min_from equal to the release is allowed: %v", err)
	}
	none := ok
	none.MinFrom = ""
	if err := none.check(); err != nil {
		t.Fatalf("no min_from is allowed: %v", err)
	}
	for name, mf := range map[string]string{"above": "26.12.1", "above by number": "100.0.0", "text": "latest", "dash": "26.11-rc"} {
		bad := ok
		bad.MinFrom = mf
		if err := bad.check(); err == nil {
			t.Errorf("min_from %s (%q) must be refused", name, mf)
		}
	}
	notDotted := ok
	notDotted.Release = "lab-1"
	if err := notDotted.check(); err == nil {
		t.Error("a min_from with a release name that cannot be ordered must be refused")
	}
}

// TestBuildRefusesNonDottedRelease: the host reads, orders and switches kept releases by dotted decimal name, so a release name it
// cannot order must not build, whether or not it names a min_from (C3-R1-5). Mutation: checking the release only when min_from is set
// lets "26.12.0-rc1" through with an empty min_from and the second case passes.
func TestBuildRefusesNonDottedRelease(t *testing.T) {
	for _, name := range []string{"26.12.0-rc1", "lab-abc123", "v26.12.0", "26.12."} {
		for _, mf := range []string{"", "26.11.0"} {
			ri := ReleaseInfo{Release: name, MinFrom: mf, MinFreeGiB: 10}
			if err := ri.check(); err == nil {
				t.Errorf("release %q with min_from %q must be refused", name, mf)
			}
		}
	}
	empty := ReleaseInfo{Release: "26.12.0", MinFreeGiB: 10}
	if err := empty.check(); err != nil {
		t.Errorf("an empty min_from is a valid release: %v", err)
	}
}

// TestBuilderAndAuditGrammarAgree holds the two grammars together: a name the builder accepts is one the audit log keeps, and the other way
// round, so release.upgraded is never written with "none" for a release that built (C3-R3-8). Mutation: widening ValidName to one part
// or four digits fails the rows below.
func TestBuilderAndAuditGrammarAgree(t *testing.T) {
	for _, name := range []string{"26.12.0", "26.12", "1.2.3", "999.999.999", "2026.12.1", "26", "1.2.3.4", "1234.1", "26..1", ".26.1", "26.12.", "26.12.0-rc1", "", "a.b", "-1.2"} {
		_, audited := audit.ParseReleaseName(name)
		if got := ValidName(name); got != audited {
			t.Errorf("%q: the builder says %v, the audit log %v", name, got, audited)
		}
		ri := ReleaseInfo{Release: name, MinFreeGiB: 10}
		if err := ri.check(); (err == nil) != audited {
			t.Errorf("%q: check() = %v, the audit log keeps it: %v", name, err, audited)
		}
	}
}
