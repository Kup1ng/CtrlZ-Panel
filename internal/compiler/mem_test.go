package compiler

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// memBackend is the database of the compiler in memory: the same contract as DB, so the loop is judged without a
// container. It keeps what the real tables keep: the outbox, the log, the artifacts and snapshots rows, the alerts.
type memBackend struct {
	mu sync.Mutex

	holder  string
	tenants map[uuid.UUID]*TenantInput
	marks   []store.OutboxMark
	members *Membership
	freeVer uint64
	freeOn  bool
	freeQPS int
	catalog *store.CatalogVersionRow
	// failed are the catalog versions one of whose tables two nodes reported (the store lists a previous one first); a version leaves the list
	// when CatalogCompensate swaps or marks it, as it leaves the store's query when it is no longer current or previous. compensated records
	// each version CatalogCompensate was asked about, and onCompensate (when set) answers it and moves m.catalog the way the swap moves the
	// current version.
	failed       []uint64
	compensated  []int64
	onCompensate func(bad int64) store.CatalogCompensation
	// compensateErr, when set, is asked at each CatalogCompensate and fails the call with what it returns.
	compensateErr func() error

	log    []store.LogRow
	arts   map[string]artifactRow
	snaps  []store.SnapshotRow
	alerts []Alert
	// problems is profile_compile_problems by tenant and profile. problemsErr makes every write of it fail while it is set, and
	// problemWrites counts the writes that were made.
	problems      map[uuid.UUID]map[uuid.UUID]store.ProfileProblem
	problemsErr   error
	problemWrites int
	// onProblems runs inside each write that is made, so that a test can change the world between two of them.
	onProblems func()

	// failCommit makes the next Commit fail with this error, once.
	failCommit error
	// failSnap makes every PutSnapshot fail with this error while it is set; snaps counts the attempts.
	failSnap  error
	snapTries int
	reads     int
	// tenantErr makes the read of one tenant fail with an error of its own.
	tenantErr map[uuid.UUID]error
	// now, when set, makes the lease run out as the database's does: a write after leaseUntil is refused with ErrLeaseLost
	// unless the holder took the lease again.
	now        func() time.Time
	leaseUntil time.Time
	// rulesErr makes the read of one tenant's rules fail after its profiles are known.
	rulesErr map[uuid.UUID]error
	// checkErr makes Check fail: the database does not answer a cheap question either.
	checkErr error
	// logAfterErr makes LogAfter fail for the read of one seq (the entry a snapshot was cut at).
	logAfterErr map[uint64]error
	// logCalls counts the calls of LogAfter.
	logCalls int
	// restore is restore_state; restarts counts the RestartLog calls that wrote, restartErr makes the next one fail with its error, once.
	restore    store.RestoreState
	restarts   int
	restartErr error
}

// head is the newest entry of the log: its seq and hash, and 0 and nil for an empty log. A restart starts a log at a seq far above 1, so the position of an
// entry in the slice is not its seq.
func (m *memBackend) head() (uint64, []byte) {
	if len(m.log) == 0 {
		return 0, nil
	}
	last := m.log[len(m.log)-1]
	return last.Seq, last.EntryHash
}

func newMem() *memBackend {
	return &memBackend{tenants: map[uuid.UUID]*TenantInput{}, members: &Membership{}, freeVer: 1, freeOn: true, freeQPS: 1000, arts: map[string]artifactRow{}}
}

func (m *memBackend) Lease(_ context.Context, holder string, secs int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.holder != "" && m.holder != holder && (m.now == nil || m.now().Before(m.leaseUntil)) {
		return false, nil
	}
	m.holder = holder
	if m.now != nil {
		m.leaseUntil = m.now().Add(time.Duration(secs) * time.Second)
	}
	return true, nil
}

// leaseHeld is the check of CompilerLeaseHeld: the holder's, and not run out.
func (m *memBackend) leaseHeld(holder string) bool {
	return m.holder == holder && (m.now == nil || m.now().Before(m.leaseUntil))
}

func (m *memBackend) Marks(_ context.Context, limit int) ([]store.OutboxMark, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]store.OutboxMark(nil), m.marks...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// fenced is the check of DB.fence: the lease is the holder's and the log's head is where the writer thinks.
func (m *memBackend) fenced(holder string, seq uint64, head []byte) error {
	if !m.leaseHeld(holder) {
		return ErrLeaseLost
	}
	if at, hash := m.head(); at != seq || (seq != 0 && string(hash) != string(head)) {
		return ErrHeadMoved
	}
	return nil
}

func (m *memBackend) Check(_ context.Context, f Fence) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checkErr != nil {
		return m.checkErr
	}
	return m.fenced(f.Holder, f.Seq, f.Head)
}

func (m *memBackend) DeleteMarks(_ context.Context, ids []uuid.UUID, f Fence) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.fenced(f.Holder, f.Seq, f.Head); err != nil {
		return err
	}
	m.dropMarks(ids)
	return nil
}

func (m *memBackend) dropMarks(ids []uuid.UUID) {
	gone := map[uuid.UUID]bool{}
	for _, id := range ids {
		gone[id] = true
	}
	kept := m.marks[:0]
	for _, k := range m.marks {
		if !gone[k.ID] {
			kept = append(kept, k)
		}
	}
	m.marks = kept
}

func (m *memBackend) Tenants(context.Context) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []uuid.UUID
	for id := range m.tenants {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return string(out[i][:]) < string(out[j][:]) })
	return out, nil
}

func (m *memBackend) Tenant(_ context.Context, id uuid.UUID, compile func(*TenantInput) *Output) (*Output, bool, error) {
	m.mu.Lock()
	m.reads++
	if err := m.tenantErr[id]; err != nil {
		m.mu.Unlock()
		return nil, false, err
	}
	in, ok := m.tenants[id]
	rerr := m.rulesErr[id]
	if ok {
		in.Stored = nil
		for _, p := range m.problems[id] {
			in.Stored = append(in.Stored, p)
		}
	}
	m.mu.Unlock()
	if !ok {
		return nil, false, nil
	}
	// The compile runs outside the lock, as it runs inside a transaction and not inside the database's own lock.
	if rerr != nil {
		cp := *in
		cp.RulesOf = func(uuid.UUID) ([]store.RuleRow, error) { return nil, rerr }
		in = &cp
	}
	out := compile(in)
	// As DB.Tenant does: the error of a read of rules is the transaction's error, and the output comes with it (W4-r5-5).
	if out != nil {
		return out, true, out.readErr
	}
	return out, true, nil
}

func (m *memBackend) SetProfileProblems(_ context.Context, tenant uuid.UUID, put []ProfileFault, drop []uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.problemsErr != nil {
		return m.problemsErr
	}
	m.problemWrites++
	if m.onProblems != nil {
		m.onProblems()
	}
	if m.problems == nil {
		m.problems = map[uuid.UUID]map[uuid.UUID]store.ProfileProblem{}
	}
	if m.problems[tenant] == nil {
		m.problems[tenant] = map[uuid.UUID]store.ProfileProblem{}
	}
	for _, id := range drop {
		delete(m.problems[tenant], id)
	}
	for _, f := range put {
		m.problems[tenant][f.Profile] = store.ProfileProblem{ProfileID: f.Profile, Reason: string(f.Reason), Suffix: f.Suffix}
	}
	return nil
}

// problem is what is stored about one profile.
func (m *memBackend) problem(tenant, profile uuid.UUID) (store.ProfileProblem, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.problems[tenant][profile]
	return p, ok
}

func (m *memBackend) Membership(context.Context) (*Membership, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.members, nil
}

func (m *memBackend) FreeDNS(context.Context) (bool, int, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.freeOn, m.freeQPS, m.freeVer, nil
}

func (m *memBackend) Catalog(context.Context) (store.CatalogVersionRow, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.catalog == nil {
		return store.CatalogVersionRow{}, false, nil
	}
	return *m.catalog, true, nil
}

func (m *memBackend) FailedCatalogVersions(_ context.Context, limit int) ([]uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]uint64(nil), m.failed...)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memBackend) CatalogCompensate(_ context.Context, bad int64) (store.CatalogCompensation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.compensated = append(m.compensated, bad)
	if m.compensateErr != nil {
		if err := m.compensateErr(); err != nil {
			return store.CompensationNone, err
		}
	}
	if m.onCompensate == nil {
		return store.CompensationNone, nil
	}
	res := m.onCompensate(bad)
	if res == store.CompensationSwapped || res == store.CompensationMarked {
		kept := m.failed[:0:0]
		for _, v := range m.failed {
			if int64(v) != bad {
				kept = append(kept, v)
			}
		}
		m.failed = kept
	}
	return res, nil
}

func (m *memBackend) Snapshots(_ context.Context, limit int) ([]store.SnapshotRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]store.SnapshotRow(nil), m.snaps...)
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memBackend) LogAfter(_ context.Context, seq uint64, limit int, each func(store.LogRow) error) error {
	m.mu.Lock()
	m.logCalls++
	if err := m.logAfterErr[seq]; err != nil {
		m.mu.Unlock()
		return err
	}
	var out []store.LogRow
	for _, r := range m.log {
		if r.Seq > seq && len(out) < limit {
			out = append(out, r)
		}
	}
	m.mu.Unlock()
	for _, r := range out {
		if err := each(r); err != nil {
			return err
		}
	}
	return nil
}

func (m *memBackend) Artifacts(context.Context) ([]artifactRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []artifactRow
	for _, a := range m.arts {
		out = append(out, a)
	}
	return out, nil
}

func (m *memBackend) Commit(_ context.Context, c *Commit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failCommit != nil {
		err := m.failCommit
		m.failCommit = nil
		return err
	}
	if !m.leaseHeld(c.Holder) {
		return ErrLeaseLost
	}
	if at, hash := m.head(); at+1 != c.Seq || (at != 0 && string(hash) != string(c.PrevHash)) {
		return ErrHeadMoved
	}
	if c.Files != nil {
		if err := c.Files(); err != nil {
			return err
		}
	}
	m.log = append(m.log, store.LogRow{Seq: c.Seq, Class: c.Class, PrevHash: c.PrevHash, EntryHash: c.EntryHash, Payload: c.Payload})
	for _, a := range c.Put {
		a.GCAfter = 0
		m.arts[string(a.Hash)] = a
	}
	for _, h := range c.GC {
		if a, ok := m.arts[string(h)]; ok && a.GCAfter == 0 {
			a.GCAfter = c.Seq
			m.arts[string(h)] = a
		}
	}
	m.dropMarks(c.Outbox)
	return nil
}

func (m *memBackend) RestoreState(context.Context) (store.RestoreState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restore, nil
}

// RestartLog is DB.RestartLog in memory: all or nothing, refused unless the flag is set and the log is empty, and the flag is cleared with the entries.
func (m *memBackend) RestartLog(_ context.Context, r *Restart) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.restartErr != nil {
		err := m.restartErr
		m.restartErr = nil
		return err
	}
	if !m.leaseHeld(r.Holder) {
		return ErrLeaseLost
	}
	if !m.restore.LogRestartWanted {
		return ErrRestartDone
	}
	if len(m.log) != 0 || len(m.snaps) != 0 {
		return ErrLogNotEmpty
	}
	if len(r.Commits) != 0 && m.restore.HeadFloor != nil && r.First <= *m.restore.HeadFloor {
		return errors.New("the first entry of the restart is not above the head floor")
	}
	for i, c := range r.Commits {
		if c.Seq != r.First+uint64(i) {
			return errors.New("the entries of the restart are not consecutive")
		}
		if c.Files != nil {
			if err := c.Files(); err != nil {
				return err
			}
		}
	}
	bound := map[string]bool{}
	for _, c := range r.Commits {
		for _, a := range c.Put {
			bound[string(a.Hash)] = true
		}
	}
	for h, a := range m.arts {
		if a.GCAfter == 0 && !bound[h] {
			a.GCAfter = r.First
			m.arts[h] = a
		}
	}
	for _, c := range r.Commits {
		m.log = append(m.log, store.LogRow{Seq: c.Seq, Class: c.Class, PrevHash: c.PrevHash, EntryHash: c.EntryHash, Payload: c.Payload})
		for _, a := range c.Put {
			a.GCAfter = 0
			m.arts[string(a.Hash)] = a
		}
		m.dropMarks(c.Outbox)
	}
	if r.Snapshot != nil {
		m.snaps = append(m.snaps, *r.Snapshot)
	}
	m.restore.LogRestartWanted = false
	m.restarts++
	return nil
}

func (m *memBackend) PutSnapshot(_ context.Context, s store.SnapshotRow, drop []uint64, holder string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snapTries++
	if m.failSnap != nil {
		return m.failSnap
	}
	if err := m.fenced(holder, s.Seq, s.EntryHash); err != nil {
		return err
	}
	m.snaps = append(m.snaps, s)
	gone := map[uint64]bool{}
	for _, d := range drop {
		gone[d] = true
	}
	kept := m.snaps[:0]
	for _, r := range m.snaps {
		if !gone[r.Seq] {
			kept = append(kept, r)
		}
	}
	m.snaps = kept
	return nil
}

func (m *memBackend) Alert(_ context.Context, a Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.alerts = append(m.alerts, a)
	return nil
}

// mark adds an outbox row for a tenant.
func (m *memBackend) mark(tenant uuid.UUID, batch uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.marks = append(m.marks, store.OutboxMark{Tenant: tenant, ID: uuid.New(), Aggregate: "endpoint_set", Subject: tenant, Batch: batch})
}

func (m *memBackend) hasAlert(r Reason) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.alerts {
		if a.Reason == r {
			return true
		}
	}
	return false
}

func (m *memBackend) seqs() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.log)
}

// ---------------------------------------------------------------------------
// The node, as the judge: shared/quarantine applies the stored entries with a fetcher over the artifact store.

type storeFetcher struct{ a Artifacts }

func (f storeFetcher) Fetch(hash [32]byte, _ policyv1.BlobKind, _ uint64) ([]byte, bool) {
	b, err := f.a.Get(hash[:])
	return b, err == nil
}

// applyAll applies the log to a fresh node state and fails the test on any refusal, quarantine or missing blob.
func applyAll(t *testing.T, m *memBackend, a Artifacts) *quarantine.State {
	t.Helper()
	st := quarantine.NewState()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.log {
		rep := quarantine.Apply(st, r.Payload, storeFetcher{a})
		if rep.Entry != nil || !rep.Advanced || len(rep.Quarantined) != 0 || len(rep.Failed) != 0 || len(rep.Missing) != 0 || len(rep.Degraded) != 0 {
			t.Fatalf("the node refused entry %d: %+v", r.Seq, rep)
		}
	}
	return st
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }

var errBoom = errors.New("boom")
