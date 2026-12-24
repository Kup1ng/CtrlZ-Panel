package compiler

import (
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// P5 B0: the two changes the compiler takes from the analytics spec, 3.2 item 1 (the profile ids of a stack) and 7.4 (a tenant
// that is deleting compiles as if it had nothing). Test A10 of 11.4 and the compiler half of the Delete Account test of 11.1.

// idsInput is one tenant whose profiles 1 and 2 hold the same rules, so they compile to one blob and only the ids tell
// them apart, with the three places a stack lives: the base, a schedule window and a client.
func idsInput() *TenantInput {
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example", "b.example")
	in.profile(uid(2, 2), "a.example", "b.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	in.Endpoints[0].Profile2ID = uid(2, 2)
	in.Windows = []store.WindowRow{{ID: uid(4, 1), EndpointID: uid(3, 1), Start: 60, End: 120, ProfileID: uid(2, 2)}}
	in.Clients = []store.CompilerClient{{ID: uid(7, 1), EndpointID: uid(3, 1), Label: "phone", ProfileID: uid(2, 2), Profile2ID: uid(2, 1)}}
	return in
}

func TestStackRecordsHoldTheirProfileIDs(t *testing.T) {
	out := CompileTenant(idsInput(), time.Unix(1_800_000_000, 0))
	rec := out.Endpoints[ub(uid(3, 1))]
	if rec == nil {
		t.Fatalf("no record: %v", out.Problems)
	}
	// Equal content is one blob, so the hash cannot name the profile: the ids are the only difference.
	if string(rec.Base.Profile1Hash) != string(rec.Base.Profile2Hash) || len(out.Blobs) != 1 {
		t.Fatalf("the two profiles were meant to share a blob: %d blobs", len(out.Blobs))
	}
	want := func(name string, s *policyv1.StackRecord, id1, id2 []byte) {
		t.Helper()
		if s == nil || string(s.Profile1Id) != string(id1) || string(s.Profile2Id) != string(id2) {
			t.Fatalf("%s holds ids %x and %x, want %x and %x", name, s.GetProfile1Id(), s.GetProfile2Id(), id1, id2)
		}
	}
	want("base", rec.Base, idb(1), idb(2))
	want("window", rec.Schedule.Windows[0].Stack, idb(2), nil)
	want("client", rec.Clients[0].Stack, idb(2), idb(1))
	if err := wire.ValidateEndpoint(rec); err != nil {
		t.Fatalf("the record does not validate: %v", err)
	}
}

// Two stacks of equal content and other profiles are two records for the diff and two objects for the view's interning.
func TestStacksOfEqualContentAreToldApartByTheirIDs(t *testing.T) {
	a, b := idsInput(), idsInput()
	b.Endpoints[0].ProfileID, b.Endpoints[0].Profile2ID = uid(2, 2), uid(2, 1)
	ra := CompileTenant(a, time.Unix(1_800_000_000, 0)).Endpoints[ub(uid(3, 1))]
	rb := CompileTenant(b, time.Unix(1_800_000_000, 0)).Endpoints[ub(uid(3, 1))]
	if proto.Equal(ra, rb) {
		t.Fatal("swapped profiles of equal content compiled to equal records")
	}
	tab := stackTable{}
	if tab.of(proto.Clone(ra.Base).(*policyv1.StackRecord)) == tab.of(proto.Clone(rb.Base).(*policyv1.StackRecord)) {
		t.Fatal("the view's table made one stack of two profiles")
	}
}

// A10: a log written by the compiler before the change holds records that bind a slot with no id. The first start of the new
// compiler compiles every tenant and writes them again, so every record of base, window and client holds its ids.
func TestFirstStartFillsTheIDsOfAnOlderLog(t *testing.T) {
	e := newEnv(t, nil)
	// The compiler of the old days: the same compile, with the ids taken out of every stack.
	e.c.compile = func(in *TenantInput, now time.Time, prev func(string) *policyv1.EndpointRecord) *Output {
		out := CompileTenantWith(in, now, prev)
		strip := func(s *policyv1.StackRecord) {
			if s != nil {
				s.Profile1Id, s.Profile2Id = nil, nil
			}
		}
		for _, r := range out.Endpoints {
			strip(r.Base)
			for _, w := range r.GetSchedule().GetWindows() {
				strip(w.Stack)
			}
			for _, c := range r.Clients {
				strip(c.Stack)
			}
		}
		return out
	}
	a := uid(1, 1)
	e.m.tenants[a] = idsInput()
	e.m.mark(a, uuid.New())
	e.tick(0)
	before := e.m.seqs()
	if before == 0 || len(e.c.View().Endpoints[ub(uid(3, 1))].Base.Profile1Id) != 0 {
		t.Fatal("the old compiler was meant to write records with no ids")
	}

	// A new process takes the lease, with no mark and no change in any table.
	e.m.holder = ""
	e.c = e.compiler(func(c *Config) { c.Holder = "w2" })
	e.tick(0)
	e.settle()
	if e.m.seqs() == before {
		t.Fatal("the first start of the new compiler wrote nothing")
	}
	rec := e.c.View().Endpoints[ub(uid(3, 1))]
	if string(rec.Base.Profile1Id) != string(idb(1)) || string(rec.Base.Profile2Id) != string(idb(2)) ||
		string(rec.Schedule.Windows[0].Stack.Profile1Id) != string(idb(2)) || string(rec.Clients[0].Stack.Profile1Id) != string(idb(2)) {
		t.Fatalf("the record still lacks ids: %+v", rec)
	}
	// The node judges the entry, and a later start has nothing left to write.
	e.node()
	n := e.m.seqs()
	e.m.holder = ""
	e.c = e.compiler(func(c *Config) { c.Holder = "w3" })
	e.tick(0)
	e.settle()
	if e.m.seqs() != n {
		t.Fatalf("a start on a filled log wrote %d entries", e.m.seqs()-n)
	}
}

// 7.4: a deleting tenant compiles to nothing, whatever its rows still say; a suspended one still compiles.
func TestDeletingTenantCompilesToNothing(t *testing.T) {
	in := idsInput()
	in.Row.AdminHold = false
	in.Endpoints[0].LegacyDNS = true
	in.Claims = []store.CompilerPrefix{{ID: uid(6, 1), EndpointID: uid(3, 1), Prefix: netip.MustParsePrefix("198.51.100.0/24")}}
	now := time.Unix(1_800_000_000, 0)
	for _, status := range []string{"active", "suspended"} {
		in.Row.Status = status
		if out := CompileTenant(in, now); len(out.Endpoints) != 1 || len(out.Claims) != 1 || len(out.Blobs) == 0 {
			t.Fatalf("a %s tenant compiled to %d endpoints, %d claims", status, len(out.Endpoints), len(out.Claims))
		}
	}
	for _, status := range []string{"deleting", "", "unknown"} {
		in.Row.Status = status
		out := CompileTenant(in, now)
		if len(out.Endpoints) != 0 || len(out.Claims) != 0 || len(out.Blobs) != 0 || len(out.Kept) != 0 {
			t.Fatalf("status %q compiled to %d endpoints, %d claims, %d blobs, %d kept", status, len(out.Endpoints), len(out.Claims), len(out.Blobs), len(out.Kept))
		}
	}
}

// 7.4 through the whole compiler, two tenants: when A starts deleting, its Endpoints, claims and blobs leave the log and the
// node holds none of them; B keeps all of its own, and a pass with no change writes nothing more.
func TestDeletingTenantLeavesTheLogAndTheOtherStays(t *testing.T) {
	e := newEnv(t, nil)
	a, b := uid(1, 1), uid(1, 2)
	ia, ib := newTenantInput(), newTenantInput()
	ia.profile(uid(2, 1), "a.example")
	ia.endpoint(uid(3, 1), uid(2, 1))
	ia.Endpoints[0].LegacyDNS = true
	ia.Claims = []store.CompilerPrefix{{ID: uid(6, 1), EndpointID: uid(3, 1), Prefix: netip.MustParsePrefix("198.51.100.0/24")}}
	ib.profile(uid(2, 2), "b.example")
	ib.endpoint(uid(3, 2), uid(2, 2))
	ib.Endpoints[0].LegacyDNS = true
	ib.Claims = []store.CompilerPrefix{{ID: uid(6, 2), EndpointID: uid(3, 2), Prefix: netip.MustParsePrefix("198.51.101.0/24")}}
	e.m.tenants[a], e.m.tenants[b] = ia, ib
	e.m.mark(a, uuid.New())
	e.m.mark(b, uuid.New())
	e.tick(0)
	if st := e.node(); len(st.Endpoints) != 2 || len(st.Claims) != 2 || len(st.Profiles) != 2 {
		t.Fatalf("before: %d endpoints, %d claims, %d blobs", len(st.Endpoints), len(st.Claims), len(st.Profiles))
	}

	ia.Row.Status = "deleting"
	e.m.mark(a, uuid.New())
	e.settle()
	last := e.entry(e.m.seqs())
	if len(last.DelEndpoints) != 1 || string(last.DelEndpoints[0]) != ub(uid(3, 1)) ||
		len(last.DelClaims) != 1 || string(last.DelClaims[0]) != ub(uid(6, 1)) || len(last.DelBlobs) != 1 || len(last.PutEndpoints) != 0 {
		t.Fatalf("the entry: %d endpoint deletes, %d claim deletes, %d blob deletes, %d puts", len(last.DelEndpoints), len(last.DelClaims), len(last.DelBlobs), len(last.PutEndpoints))
	}
	st := e.node()
	if _, ok := st.Endpoints[uid(3, 1)]; ok || len(st.Endpoints) != 1 || len(st.Claims) != 1 || len(st.Profiles) != 1 {
		t.Fatalf("after: %d endpoints, %d claims, %d blobs", len(st.Endpoints), len(st.Claims), len(st.Profiles))
	}
	if _, ok := st.Endpoints[uid(3, 2)]; !ok {
		t.Fatal("tenant B lost its Endpoint")
	}
	if e.c.View().owner[ub(uid(3, 2))] != b {
		t.Fatal("tenant B lost its ownership")
	}
	n := e.m.seqs()
	e.m.mark(a, uuid.New())
	e.settle()
	if e.m.seqs() != n {
		t.Fatalf("a second pass over the deleting tenant wrote %d entries", e.m.seqs()-n)
	}
}

// idb is the 16 bytes of profile n's id.
func idb(n byte) []byte { u := uid(2, n); return u[:] }

// 7.4 after a failover (B0-r1-1, B0-r1-3): the tenant turns to deleting and its mark is not yet handled when another process
// takes the lease. That compiler's view has no owner, so the deletes must come from what its own read lists. Tenant B is
// untouched, and the mark is consumed with the records gone.
func TestDeletingTenantIsDeletedByACompilerThatJustStarted(t *testing.T) {
	e := newEnv(t, nil)
	a, b := uid(1, 1), uid(1, 2)
	ia, ib := newTenantInput(), newTenantInput()
	ia.profile(uid(2, 1), "a.example")
	ia.endpoint(uid(3, 1), uid(2, 1))
	ia.Endpoints[0].LegacyDNS = true
	ia.Claims = []store.CompilerPrefix{{ID: uid(6, 1), EndpointID: uid(3, 1), Prefix: netip.MustParsePrefix("198.51.100.0/24")}}
	ib.profile(uid(2, 2), "b.example")
	ib.endpoint(uid(3, 2), uid(2, 2))
	ib.Endpoints[0].LegacyDNS = true
	ib.Claims = []store.CompilerPrefix{{ID: uid(6, 2), EndpointID: uid(3, 2), Prefix: netip.MustParsePrefix("198.51.101.0/24")}}
	e.m.tenants[a], e.m.tenants[b] = ia, ib
	e.m.mark(a, uuid.New())
	e.m.mark(b, uuid.New())
	e.tick(0)
	if st := e.node(); len(st.Endpoints) != 2 || len(st.Claims) != 2 {
		t.Fatalf("before: %d endpoints, %d claims", len(st.Endpoints), len(st.Claims))
	}

	ia.Row.Status = "deleting"
	e.m.mark(a, uuid.New())
	// A new process takes the lease before the mark is handled.
	e.m.holder = ""
	e.c = e.compiler(func(c *Config) { c.Holder = "w2" })
	e.tick(0)
	e.settle()
	st := e.node()
	if _, ok := st.Endpoints[uid(3, 1)]; ok || len(st.Endpoints) != 1 || len(st.Claims) != 1 || len(st.Profiles) != 1 {
		t.Fatalf("after: %d endpoints, %d claims, %d blobs", len(st.Endpoints), len(st.Claims), len(st.Profiles))
	}
	if _, ok := st.Endpoints[uid(3, 2)]; !ok {
		t.Fatal("tenant B lost its Endpoint")
	}
}

// Keep-last-good rests on the record in the log, and a deletion takes the records out. So an Endpoint whose profile does not
// compile when its account is brought back has nothing to fall back to: it is not served until the profile compiles (p4-nodes,
// an accepted limit, which the operator alert states). What this holds: the alert is raised for that account, the other
// tenant is untouched, and the Endpoint comes back by itself once the profile is mended.
func TestAFailingProfileOfAnAccountBroughtBackIsNotServedUntilItCompiles(t *testing.T) {
	e := newEnv(t, nil)
	a, b := uid(1, 1), uid(1, 2)
	ia, ib := newTenantInput(), newTenantInput()
	ia.profile(uid(2, 1), "a.example")
	ia.endpoint(uid(3, 1), uid(2, 1))
	ib.profile(uid(2, 2), "b.example")
	ib.endpoint(uid(3, 2), uid(2, 2))
	e.m.tenants[a], e.m.tenants[b] = ia, ib
	e.m.mark(a, uuid.New())
	e.m.mark(b, uuid.New())
	e.tick(0)
	breakProfile(ia, uid(2, 1))
	e.m.mark(a, uuid.New())
	e.settle()
	if st := e.node(); len(st.Endpoints) != 2 {
		t.Fatalf("a failing profile of a live account keeps its Endpoint: %d served", len(st.Endpoints))
	}

	ia.Row.Status = "deleting"
	e.m.mark(a, uuid.New())
	e.settle()
	ia.Row.Status = "active"
	e.m.mark(a, uuid.New())
	e.settle()
	st := e.node()
	if _, ok := st.Endpoints[uid(3, 1)]; ok {
		t.Fatal("an Endpoint with no record and a failing profile was published")
	}
	if _, ok := st.Endpoints[uid(3, 2)]; !ok || len(st.Endpoints) != 1 {
		t.Fatalf("tenant B: %d endpoints served", len(st.Endpoints))
	}
	if !e.alertFor(ReasonProfile, a) || e.alertFor(ReasonProfile, b) {
		t.Fatal("the failure has to be reported for the account that has it, and for it alone")
	}

	mendProfile(ia)
	e.m.mark(a, uuid.New())
	e.settle()
	if _, ok := e.node().Endpoints[uid(3, 1)]; !ok {
		t.Fatal("the Endpoint did not come back once its profile compiled")
	}
}
