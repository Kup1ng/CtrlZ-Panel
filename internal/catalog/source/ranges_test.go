package source

import "testing"

// Catches: a range that would hold the first revision of a list at the size the first and the third real data run counted
// (2026-12-24), so that a person has to accept a healthy list by hand; and a range widened until an empty list would pass it.
func TestRangesHoldWhatTheRealRunsCounted(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for id, count := range map[string]int64{
		"hagezi/native.roku": 54, "shadowwhisperer/ai": 166, "ut1/drogue": 436, "ut1/filehosting": 940,
		"geosite": 41155, "geosite/category-netdisk-!cn": 58, "geosite/category-urlshortner": 5, "geosite/category-vpnservices": 69,
		"geosite/category-ir": 188,
	} {
		s, ok := reg.Get(id)
		if !ok {
			t.Fatalf("%s is not in the registry", id)
		}
		if !s.Expect.Contains(count) || s.Expect.Contains(0) {
			t.Errorf("%s: %d entries against %+v", id, count, s.Expect)
		}
	}
	// Iran's IPv6 space in the file of December 2026: about 3,900 networks of /32, each 2^32 of /64. The bound stays under the space
	// of the countries with the most, so a file that gives Iran another country's networks is still held.
	dbip, _ := reg.Get("dbip")
	if six := dbip.ExpectModes["ir_ipv6_64s"]; !six.Contains(16_719_479_837_586) || six.Contains(200_000_000_000_000) {
		t.Errorf("dbip: ir_ipv6_64s against %+v", six)
	}
}
