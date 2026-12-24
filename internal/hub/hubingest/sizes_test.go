package hubingest

import "testing"

// TestTheMemoryTableIsTheOneOfSection116 pins the numbers of the table in P5 11.6 (bodies 50, pieces 90, opened batches 10, domain
// arrays 25, ceilings 35, maps 20, cut marks 2, which add up to 232 under HubIngestBytes 235 MiB). The other test of this package checks that the
// parts add up and that two of them match the constants of the code; this one fails when a part is changed without the table of the spec,
// and so without MEM_HUB, which the Compose profile test reads from HubIngestBytes.
func TestTheMemoryTableIsTheOneOfSection116(t *testing.T) {
	for _, p := range []struct {
		name      string
		got, want int
	}{
		{"bodies", BodiesBytes, 50 << 20}, {"pieces", PiecesBytes, 90 << 20}, {"opened batches", OpenedBytes, 10 << 20},
		{"domain arrays", DomainBytes, 25 << 20}, {"ceilings", CeilingBytes, 35 << 20}, {"maps", MapsBytes, 20 << 20}, {"cut marks", CutsBytes, 2 << 20},
		{"HubIngestBytes", HubIngestBytes, 235 << 20},
	} {
		if p.got != p.want {
			t.Errorf("%s is %d MiB, the table of 11.6 says %d", p.name, p.got>>20, p.want>>20)
		}
	}
	if sum := BodiesBytes + PiecesBytes + OpenedBytes + DomainBytes + CeilingBytes + MapsBytes + CutsBytes; sum != 232<<20 {
		t.Errorf("the parts add up to %d MiB, want 232", sum>>20)
	}
	// The sizes the table is built on are the inputs of 11.6: 20,000 tenants, 4 nodes, 2 days.
	if sizingTenants != 20_000 || sizingNodes != 4 || sizingDays != 2 {
		t.Errorf("the table is built on %d tenants, %d nodes and %d days", sizingTenants, sizingNodes, sizingDays)
	}
}
