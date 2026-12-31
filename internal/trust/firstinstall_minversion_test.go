package trust

import "testing"

// C3-SEC-W22-4: installing a release again (a repair) must not lower the highest min_version this host put in use, and a release that signs
// a higher one raises it. Mutation: leaving the carry-over out of FirstInstall makes the second read return 10 instead of 50.
func TestFirstInstallKeepsTheMinVersionHighWaterMark(t *testing.T) {
	ks := newKeyset(t)
	raw, err := EncodeRoot(firstRoot(t, ks))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	install := func(minVersion uint64) uint64 {
		t.Helper()
		if err := FirstInstall(dir, raw, PublicOf(ks.catalog), Versions{Panel: "1.0.0", Node: 5, MinVersion: minVersion}, false, false); err != nil {
			t.Fatal(err)
		}
		v, err := ReadVersions(dir)
		if err != nil {
			t.Fatal(err)
		}
		return v.MinVersion
	}
	if got := install(50); got != 50 {
		t.Fatalf("first install: min_version %d, want 50", got)
	}
	if got := install(10); got != 50 {
		t.Errorf("a repair install of a release with a lower floor: min_version %d, want 50", got)
	}
	if got := install(0); got != 50 {
		t.Errorf("a repair install with no floor: min_version %d, want 50", got)
	}
	if got := install(90); got != 90 {
		t.Errorf("a release with a higher floor: min_version %d, want 90", got)
	}
}
