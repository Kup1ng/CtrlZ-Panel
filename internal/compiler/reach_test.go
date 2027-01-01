package compiler

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The membership half of p4-nodes 11.2 N9 and the cases of shared-contract 8a.11 L5: a change of the node table writes no
// outbox row, yet the log carries it within the cap of the merge window and one pass, at the major of the latest entry while a
// node that has reported none is in the table's rows.

// reachBound is that time on the compiler's clock: the Cap of 10 s plus one Interval of 500 ms.
const reachBound = 10500 * time.Millisecond

// member is a node row in a slot, with a public address of its own and, when it is active, a key.
func member(slot int, status string, major int) store.MemberNode {
	ip := []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"}[slot-1]
	n := store.MemberNode{ID: uid(9, byte(slot)), Status: status, Slot: slot, DNSIP: ip, ProxyIP: ip, BlobMajor: major}
	if status != "pending" {
		n.SPKI = bytes.Repeat([]byte{byte(slot)}, 32)
	}
	return n
}

// commitFleet replaces the node rows, as one committed change. The first two nodes are the global pair. No outbox row is written.
func (e *env) commitFleet(primary, fallback int, nodes ...store.MemberNode) {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	e.m.members = &Membership{Nodes: slices.Clone(nodes), Global: uid(8, 1),
		Pairs: []store.MemberPair{{ID: uid(8, 1), Primary: uid(9, byte(primary)), Fallback: uid(9, byte(fallback))}}}
}

// commitTwoPairs replaces the node rows with four nodes in two pairs, the first and second and the third and fourth, and
// makes the pair of the given number the global one: a switch needs a second pair that the log already carries.
func (e *env) commitTwoPairs(global byte, nodes ...store.MemberNode) {
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	e.m.members = &Membership{Nodes: slices.Clone(nodes), Global: uid(8, global), Pairs: []store.MemberPair{
		{ID: uid(8, 1), Primary: uid(9, 1), Fallback: uid(9, 2)},
		{ID: uid(8, 2), Primary: uid(9, 3), Fallback: uid(9, 4)},
	}}
}

// reach is called right after a change is committed. It ticks until an entry after `from` satisfies want and fails past
// reachBound. With busy set, that tenant marks before every pass, so the quiet window of 2 s never ends the merge and only the
// cap does: the worst case the bound has to cover.
func (e *env) reach(from int, busy uuid.UUID, what string, want func(*policyv1.ConfigEntry) bool) *policyv1.ConfigEntry {
	e.t.Helper()
	const step = 500 * time.Millisecond
	for waited := step; waited <= reachBound; waited += step {
		if busy != uuid.Nil {
			e.m.mark(busy, uuid.New())
		}
		e.tick(step)
		for i := from + 1; i <= e.m.seqs(); i++ {
			if ent := e.entry(i); want(ent) {
				return ent
			}
		}
	}
	e.t.Fatalf("%s is not in the log %s after it was committed", what, reachBound)
	return nil
}

// busyTenant is a tenant with one Endpoint, whose marks keep the merge window open without changing anything.
func (e *env) busyTenant() uuid.UUID {
	id := uid(1, 1)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	e.m.tenants[id] = in
	return id
}

// nodeIn finds a node of an entry's table, nil when the entry has no table or not that node.
func nodeIn(ent *policyv1.ConfigEntry, id uuid.UUID) *policyv1.NodeEntry {
	for _, n := range ent.GetPairTable().GetNodes() {
		if bytes.Equal(n.NodeId, id[:]) {
			return n
		}
	}
	return nil
}

// emptied says the entry carries the node with no key, which is how a revocation reaches a node.
func emptied(id uuid.UUID) func(*policyv1.ConfigEntry) bool {
	return func(ent *policyv1.ConfigEntry) bool {
		n := nodeIn(ent, id)
		return n != nil && len(n.SpkiSha256) == 0
	}
}

// Mutants: the membership compared only when a mark is waiting (the quiet cases); the window ended by quiet alone, with no cap
// (the busy cases); a field of the table left out of the compare or of the build.
func TestEveryMembershipChangeReachesTheLogWithinTheBound(t *testing.T) {
	one, two, three := member(1, "active", 1), member(2, "active", 1), member(3, "active", 1)
	edited := one
	edited.DNSIP = "1.0.0.1"
	revoked := three
	revoked.Status = "revoked"
	four, second := member(4, "active", 1), uid(8, 2)
	changes := []struct {
		name string
		// start is the fleet the log holds before the change; nil is the three nodes with the first two paired.
		start  func(e *env)
		commit func(e *env)
		want   func(*policyv1.ConfigEntry) bool
	}{
		{"a revocation", nil, func(e *env) { e.commitFleet(1, 2, one, two, revoked) }, emptied(three.ID)},
		{"an address edit", nil, func(e *env) { e.commitFleet(1, 2, edited, two, three) }, func(ent *policyv1.ConfigEntry) bool {
			n := nodeIn(ent, one.ID)
			return n != nil && bytes.Equal(n.DnsIp, []byte{1, 0, 0, 1})
		}},
		{"a pair change", nil, func(e *env) { e.commitFleet(2, 1, one, two, three) }, func(ent *policyv1.ConfigEntry) bool {
			p := ent.GetPairTable().GetPairs()
			return len(p) == 1 && bytes.Equal(p[0].Primary, two.ID[:])
		}},
		{"a new active node", nil, func(e *env) { e.commitFleet(1, 2, one, two, three, four) }, func(ent *policyv1.ConfigEntry) bool {
			return len(nodeIn(ent, four.ID).GetSpkiSha256()) == 32
		}},
		// An entry without a table has no node either, so the two that stay are asked for as well.
		{"a removal of a node in no pair", nil, func(e *env) { e.commitFleet(1, 2, one, two) }, func(ent *policyv1.ConfigEntry) bool {
			return len(ent.GetPairTable().GetNodes()) == 2 && nodeIn(ent, three.ID) == nil
		}},
		{"a switch of the global pair",
			func(e *env) { e.commitTwoPairs(1, one, two, three, four) },
			func(e *env) { e.commitTwoPairs(2, one, two, three, four) },
			func(ent *policyv1.ConfigEntry) bool {
				return bytes.Equal(ent.GetPairTable().GetGlobalPairId(), second[:])
			}},
	}
	for _, c := range changes {
		for _, loaded := range []bool{false, true} {
			name := c.name + " on a quiet fleet"
			if loaded {
				name = c.name + " while a tenant keeps the window open"
			}
			t.Run(name, func(t *testing.T) {
				e := newEnv(t, nil)
				busy := e.busyTenant()
				if c.start != nil {
					c.start(e)
				} else {
					e.commitFleet(1, 2, one, two, three)
				}
				e.tick(0)
				e.settle()
				from := e.m.seqs()
				if !loaded {
					busy = uuid.Nil
				}
				c.commit(e)
				e.reach(from, busy, c.name, c.want)
			})
		}
	}
}

// The named cases of shared-contract 8a.11 L5, with the latest entry at major 2: a pending row with no report, and separately an
// active row approved just before that has sent no Heartbeat, while a third node is revoked; then the same two while a bump to 3
// is due and every other node reports 3. In the database version_info is NOT NULL and '{}' until a Heartbeat, so "no report" is a
// blob_major_max of 0 here and of SQL NULL there.
//
// Mutants: a compiler that leaves a node with no report out of the minimum (bump cases: the bump goes out early); one that waits
// for every node to report before it writes (all four: the revocation never arrives); one whose entries carry the gate's value
// instead of the latest major, with such a node counted as 0 or as 1 (all four: the major of the revocation entry).
func TestARevocationGoesOutAtTheLatestMajorWhileANodeHasNoReport(t *testing.T) {
	for _, status := range []string{"pending", "active"} {
		for _, bump := range []bool{false, true} {
			name := "a pending row"
			if status == "active" {
				name = "an active row with no Heartbeat"
			}
			if bump {
				name += " with a bump due"
			}
			t.Run(name, func(t *testing.T) {
				e := newEnv(t, func(c *Config) { c.BlobMajor = 2 })
				busy := e.busyTenant()
				one, two, three := member(1, "active", 2), member(2, "active", 2), member(3, "active", 2)
				e.commitFleet(1, 2, one, two, three)
				e.tick(0)
				e.settle()
				if e.c.View().Major != 2 {
					t.Fatalf("the latest entry is at major %d, want 2", e.c.View().Major)
				}
				if bump {
					e.c.cfg.BlobMajor = 3
					one.BlobMajor, two.BlobMajor, three.BlobMajor = 3, 3, 3
				}
				row := member(4, status, 0)
				from := e.m.seqs()
				if status == "active" {
					// Approved just before: the approval's own window is still open when the revocation commits.
					e.commitFleet(1, 2, one, two, three, row)
					e.tick(500 * time.Millisecond)
				}
				three.Status = "revoked"
				e.commitFleet(1, 2, one, two, three, row)
				ent := e.reach(from, busy, "the revocation", emptied(three.ID))
				if ent.MinBlobMajor != 2 {
					t.Fatalf("the revocation entry is at major %d, want the latest, 2", ent.MinBlobMajor)
				}
				if n := nodeIn(ent, row.ID); (status == "active") != (len(n.GetSpkiSha256()) == 32) {
					t.Fatalf("the row under test in the table: %v", n)
				}
				// Three more windows: nothing goes above the latest major while the row has reported nothing.
				for i := 0; i < 60; i++ {
					e.m.mark(busy, uuid.New())
					e.tick(500 * time.Millisecond)
				}
				for i := 1; i <= e.m.seqs(); i++ {
					if m := e.entry(i).MinBlobMajor; m > 2 {
						t.Fatalf("entry %d is at major %d before every node reported it", i, m)
					}
				}
				if !bump {
					return
				}
				if !e.m.hasAlert(ReasonMajorGate) {
					t.Fatal("the held bump raised no alert")
				}
				// The hold was the row's doing and nothing else's: once it reports, the bump goes out.
				e.commitFleet(1, 2, one, two, three, member(4, "active", 3))
				e.settle()
				last := e.entry(e.m.seqs())
				if last.Class != commonv1.EntryClass_ENTRY_CLASS_CATALOG || last.MinBlobMajor != 3 {
					t.Fatalf("after the report the last entry is class %v at major %d, want the bump to 3", last.Class, last.MinBlobMajor)
				}
			})
		}
	}
}
