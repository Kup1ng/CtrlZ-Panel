package hubingest

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// TestTheMemoryTableIsTheOneOfSection116 pins the numbers of the table in P5 11.6 (bodies 50, pieces 185, opened batches 10, domain
// arrays 25, ceilings 35, maps 20, cut marks 2, which add up to 327 under HubIngestBytes 330 MiB). The other test of this package checks that the
// parts add up and that two of them match the constants of the code; this one fails when a part is changed without the table of the spec.
//
// Mutations: a part changed in memory.go alone.
func TestTheMemoryTableIsTheOneOfSection116(t *testing.T) {
	for _, p := range []struct {
		name      string
		got, want int
	}{
		{"bodies", BodiesBytes, 50 << 20}, {"pieces", PiecesBytes, 185 << 20}, {"opened batches", OpenedBytes, 10 << 20},
		{"domain arrays", DomainBytes, 25 << 20}, {"ceilings", CeilingBytes, 35 << 20}, {"maps", MapsBytes, 20 << 20}, {"cut marks", CutsBytes, 2 << 20},
		{"HubIngestBytes", HubIngestBytes, 330 << 20},
	} {
		if p.got != p.want {
			t.Errorf("%s is %d MiB, the table of 11.6 says %d", p.name, p.got>>20, p.want>>20)
		}
	}
	if sum := BodiesBytes + PiecesBytes + OpenedBytes + DomainBytes + CeilingBytes + MapsBytes + CutsBytes; sum != 327<<20 {
		t.Errorf("the parts add up to %d MiB, want 327", sum>>20)
	}
	// The sizes the table is built on are the inputs of 11.6: 20,000 tenants, 4 nodes, 2 days.
	if sizingTenants != 20_000 || sizingNodes != 4 || sizingDays != 2 {
		t.Errorf("the table is built on %d tenants, %d nodes and %d days", sizingTenants, sizingNodes, sizingDays)
	}
}

// restOfHubBytes is what the hub needs beside the analytics ingest under its Go memory limit (11.6 as built): its node streams and the
// rest of P1 to P4.
const restOfHubBytes = 210 << 20

// Every profile has to fit the table, the mini one included: the ingest holds as much on a small host as on a large one. The Go
// limit of the hub leaves restOfHubBytes beside HubIngestBytes, and the container's limit is above the Go limit, so the collector
// works harder before the kernel kills the hub.
//
// Mutations: HubIngestBytes raised without MEM_HUB and GOMEMLIMIT_HUB; a smaller GOMEMLIMIT_HUB; MEM_HUB under it.
func TestEveryProfileHoldsTheMemoryOfTheIngest(t *testing.T) {
	for _, profile := range []string{"mini", "small", "standard"} {
		raw, err := os.ReadFile("../../../deploy/compose/profiles/" + profile + ".env")
		if err != nil {
			t.Fatal(err)
		}
		read := func(name string, re *regexp.Regexp) int {
			m := re.FindSubmatch(raw)
			if m == nil {
				t.Fatalf("%s.env has no %s", profile, name)
			}
			n, err := strconv.Atoi(string(m[1]))
			if err != nil {
				t.Fatal(err)
			}
			if len(m) > 2 && string(m[2]) == "g" {
				n *= 1024
			}
			return n << 20
		}
		mem := read("MEM_HUB", regexp.MustCompile(`(?m)^MEM_HUB=([0-9]+)([mg])\r?$`))
		soft := read("GOMEMLIMIT_HUB", regexp.MustCompile(`(?m)^GOMEMLIMIT_HUB=([0-9]+)MiB\r?$`))
		if soft-HubIngestBytes < restOfHubBytes {
			t.Errorf("%s: GOMEMLIMIT_HUB %d MiB leaves %d MiB beside HubIngestBytes, want %d", profile, soft>>20, (soft-HubIngestBytes)>>20, restOfHubBytes>>20)
		}
		if mem <= soft {
			t.Errorf("%s: MEM_HUB %d MiB is not above GOMEMLIMIT_HUB %d MiB", profile, mem>>20, soft>>20)
		}
	}
}
