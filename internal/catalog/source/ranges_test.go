package source

import "testing"

// Catches: a range that would hold the first revision of a list at the size the first real data run counted (2026-12-24), so
// that a person has to accept a healthy list by hand; and a range widened until an empty list would pass it.
func TestRangesHoldWhatTheFirstRunCounted(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for id, count := range map[string]int64{"hagezi/native.roku": 54, "shadowwhisperer/ai": 166, "ut1/drogue": 436, "ut1/filehosting": 940} {
		s, ok := reg.Get(id)
		if !ok {
			t.Fatalf("%s is not in the registry", id)
		}
		if !s.Expect.Contains(count) || s.Expect.Contains(0) {
			t.Errorf("%s: %d entries against %+v", id, count, s.Expect)
		}
	}
}
