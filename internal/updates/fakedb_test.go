package updates_test

import (
	"bytes"
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// fakeDB is the worker's database in memory: the tables the engine reads and writes, with the rules that the real statements and indexes
// enforce and that the engine relies on (one row a kind and version, one active and one previous, a failed row not activatable). A
// transaction that fails is undone, as Postgres would.
type fakeDB struct {
	mu  sync.Mutex
	now func() time.Time
	// failStage makes BundleStage fail, as a store that is down would.
	failStage error
	// failSettle and failAlert make the settling of a request and the raising of an alert fail.
	failSettle, failAlert error
	// stealLease makes LeaseTake answer that another holder has the lease.
	stealLease bool
	// stealAfter, when above zero, lets that many takes succeed and then answers that another holder has the lease (takes counts them). A
	// test steals the lease in the middle of a pass this way, without an importer to do it.
	stealAfter, takes int
	// takeErr, when set, is what LeaseTake fails with once takeErrAfter takes have succeeded: a store that blinks, as opposed to a lease that
	// another holder took.
	takeErr      error
	takeErrAfter int
	// failKind makes the reading of the rows of that kind fail with failKindErr, and failUploads makes the reading of the upload rows
	// fail: a store that fails one query and not the rest.
	failKind    string
	failKindErr error
	failUploads error
	// failStatusSet makes the write of a class row fail: a store that refuses the write, as opposed to one whose read stumbles.
	failStatusSet error
	// failActivate makes the activation of a row fail, so the row stays staged and the same file reaches the importer again.
	failActivate error
	fakeState
}

// fakeState is everything a transaction may change, so a failed one can be undone by assigning the old copy back.
type fakeState struct {
	bundles  []store.Bundle
	requests []store.BundleRequest
	uploads  []store.BundleUpload
	wants    []store.NodeBundleWant
	status   map[string]store.UpdateClass
	// hostRuns is what the newest good host run of each class left: the manifest version of `panel` and `os` (HostClassRuns).
	hostRuns map[string]int64
	// hostEnd is when each of those runs ended; zero (absent) is a run with no end time, which gives the class no age.
	hostEnd map[string]time.Time
	alerts  []fakeAlert
	lease   struct {
		holder  string
		expires time.Time
	}
	swept int
}

type fakeAlert struct {
	Severity, Kind, Key string
	Params              []byte
	Open                bool
}

func newFakeDB(now func() time.Time) *fakeDB {
	d := &fakeDB{now: now}
	d.status = map[string]store.UpdateClass{}
	for _, c := range updates.Classes() {
		d.status[string(c)] = store.UpdateClass{Class: string(c), State: "never", Enabled: true}
	}
	return d
}

func (d *fakeDB) snapshot() fakeState {
	c := d.fakeState
	c.bundles = append([]store.Bundle(nil), d.bundles...)
	c.requests = append([]store.BundleRequest(nil), d.requests...)
	c.uploads = append([]store.BundleUpload(nil), d.uploads...)
	c.wants = append([]store.NodeBundleWant(nil), d.wants...)
	c.alerts = append([]fakeAlert(nil), d.alerts...)
	c.status = map[string]store.UpdateClass{}
	for k, v := range d.status {
		c.status[k] = v
	}
	return c
}

// Do runs fn under one lock and undoes it when fn fails.
func (d *fakeDB) Do(_ context.Context, fn func(updates.Tx) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	snap := d.snapshot()
	if err := fn((*fakeTx)(d)); err != nil {
		d.fakeState = snap
		return err
	}
	return nil
}

func (d *fakeDB) Sweep(context.Context, time.Time) error { d.swept++; return nil }

type fakeTx fakeDB

func (t *fakeTx) BundleStage(s store.BundleStage) (uuid.UUID, error) {
	if t.failStage != nil {
		return uuid.Nil, t.failStage
	}
	for _, b := range t.bundles {
		if b.Kind == s.Kind && b.Version == s.Version {
			return uuid.Nil, store.ErrBundleVersionConflict
		}
	}
	b := store.Bundle{ID: uuid.New(), Kind: s.Kind, Version: s.Version, SHA256: s.SHA256, ManifestSHA256: s.ManifestSHA256, StoreRef: s.StoreRef,
		State: "staged", MinVersion: s.MinVersion, Tag: s.Tag, Origin: s.Origin, Signer: s.Signer, BuiltAt: s.BuiltAt, ExpiresAt: s.ExpiresAt, CreatedAt: t.now()}
	sz := s.SizeBytes
	b.SizeBytes = &sz
	t.bundles = append(t.bundles, b)
	return b.ID, nil
}

func (t *fakeTx) BundleGet(kind string, version int64) (store.Bundle, error) {
	for _, b := range t.bundles {
		if b.Kind == kind && b.Version == version {
			return b, nil
		}
	}
	return store.Bundle{}, store.ErrNotFound
}

func (t *fakeTx) BundlesOfKind(kind string, limit int) ([]store.Bundle, error) {
	if t.failKindErr != nil && kind == t.failKind {
		return nil, t.failKindErr
	}
	var out []store.Bundle
	for _, b := range t.bundles {
		if b.Kind == kind {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *fakeTx) BundleSetState(id uuid.UUID, state string, at *time.Time, code string) (bool, error) {
	for i := range t.bundles {
		if t.bundles[i].ID == id {
			t.bundles[i].State, t.bundles[i].ActivatedAt, t.bundles[i].ErrorCode = state, at, code
			return true, nil
		}
	}
	return false, nil
}

// BundleActivate follows store.GlobalTx.BundleActivate: the old previous goes back to staged, the old active becomes previous.
func (t *fakeTx) BundleActivate(kind string, version int64, at time.Time) error {
	if t.failActivate != nil {
		return t.failActivate
	}
	ti, ai, pi := -1, -1, -1
	for i, b := range t.bundles {
		if b.Kind != kind {
			continue
		}
		if b.Version == version {
			ti = i
		}
		switch b.State {
		case "active":
			ai = i
		case "previous":
			pi = i
		}
	}
	if ti < 0 {
		return store.ErrNotFound
	}
	if t.bundles[ti].State == "active" {
		return nil
	}
	if s := t.bundles[ti].State; s != "staged" && s != "previous" {
		return store.ErrBundleNotActivatable
	}
	if pi >= 0 {
		t.bundles[pi].State = "staged"
	}
	if ai >= 0 {
		t.bundles[ai].State = "previous"
	}
	t.bundles[ti].State, t.bundles[ti].ActivatedAt = "active", &at
	return nil
}

func (t *fakeTx) BundleDelete(id uuid.UUID) (bool, error) {
	for i, b := range t.bundles {
		if b.ID == id {
			if b.State == "active" || b.State == "previous" {
				return false, nil
			}
			t.bundles = append(t.bundles[:i], t.bundles[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (t *fakeTx) BundleRequestNext() (store.BundleRequest, bool, error) {
	for _, r := range t.requests {
		if r.DoneAt == nil {
			return r, true, nil
		}
	}
	return store.BundleRequest{}, false, nil
}

func (t *fakeTx) BundleRequestDone(id uuid.UUID, at time.Time, code string) (bool, error) {
	for i := range t.requests {
		if t.requests[i].ID == id && t.requests[i].DoneAt == nil {
			t.requests[i].DoneAt, t.requests[i].ResultCode = &at, code
			return true, nil
		}
	}
	return false, nil
}

func (t *fakeTx) BundleRollbacksRunning(limit int) ([]uuid.UUID, error) {
	var out []uuid.UUID
	for _, r := range t.requests {
		if r.Action == "rollback" && r.DoneAt != nil && r.ResultCode == store.RollbackRunning && len(out) < limit {
			out = append(out, r.ID)
		}
	}
	return out, nil
}

func (t *fakeTx) BundleRequestSettle(id uuid.UUID, from, to string) (bool, error) {
	if t.failSettle != nil {
		return false, t.failSettle
	}
	for i := range t.requests {
		if t.requests[i].ID == id && t.requests[i].DoneAt != nil && t.requests[i].ResultCode == from {
			t.requests[i].ResultCode = to
			return true, nil
		}
	}
	return false, nil
}

func (t *fakeTx) BundleUploadsReceivedBySHA256(sha []byte) ([]store.BundleUpload, error) {
	if t.failUploads != nil {
		return nil, t.failUploads
	}
	var out []store.BundleUpload
	for _, u := range t.uploads {
		if u.State == "received" && bytes.Equal(u.SHA256, sha) {
			out = append(out, u)
		}
	}
	return out, nil
}

func (t *fakeTx) BundleUploadsLive(limit int) ([]uuid.UUID, error) {
	var out []uuid.UUID
	for _, u := range t.uploads {
		if u.State == "open" || u.State == "received" {
			out = append(out, u.ID)
		}
	}
	return out, nil
}

func (t *fakeTx) BundleUploadSetState(id uuid.UUID, state, code string) (bool, error) {
	for i := range t.uploads {
		if t.uploads[i].ID == id {
			t.uploads[i].State, t.uploads[i].ErrorCode = state, code
			return true, nil
		}
	}
	return false, nil
}

func (t *fakeTx) NodeBundleWantsOfKind(kind string, limit int) ([]store.NodeBundleWant, error) {
	var out []store.NodeBundleWant
	for _, w := range t.wants {
		if w.Kind == kind {
			out = append(out, w)
		}
	}
	return out, nil
}

func (t *fakeTx) UpdateStatusAll() ([]store.UpdateClass, error) {
	var out []store.UpdateClass
	for _, v := range t.status {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Class < out[j].Class })
	return out, nil
}

func (t *fakeTx) HostClassRuns() (map[string]store.HostRun, error) {
	out := map[string]store.HostRun{}
	for k, v := range t.hostRuns {
		out[k] = store.HostRun{Version: v, FinishedAt: t.hostEnd[k]}
	}
	return out, nil
}

func (t *fakeTx) UpdateStatusSet(c store.UpdateClass) (bool, error) {
	if t.failStatusSet != nil {
		return false, t.failStatusSet
	}
	old, ok := t.status[c.Class]
	if !ok {
		return false, nil
	}
	c.Enabled = old.Enabled // the worker does not write the admin's switch
	t.status[c.Class] = c
	return true, nil
}

func (t *fakeTx) AlertOnce(sev, kind string, key closed.Key, params closed.Params) (bool, error) {
	if key.String() == "" {
		return false, store.ErrConstraint
	}
	if t.failAlert != nil {
		return false, t.failAlert
	}
	for _, a := range t.alerts {
		if a.Open && a.Kind == kind && a.Key == key.String() {
			return false, nil
		}
	}
	t.alerts = append(t.alerts, fakeAlert{Severity: sev, Kind: kind, Key: key.String(), Params: params.JSON(), Open: true})
	return true, nil
}

func (t *fakeTx) WorkerAlertClose(kind string, key closed.Key) (int, error) {
	n := 0
	for i := range t.alerts {
		if t.alerts[i].Open && t.alerts[i].Kind == kind && t.alerts[i].Key == key.String() {
			t.alerts[i].Open = false
			n++
		}
	}
	return n, nil
}

func (t *fakeTx) LeaseTake(name, holder string, secs int) (bool, error) {
	t.takes++
	if t.takeErr != nil && t.takes > t.takeErrAfter {
		return false, t.takeErr
	}
	if t.stealLease || (t.stealAfter > 0 && t.takes > t.stealAfter) {
		return false, nil
	}
	if t.lease.holder != "" && t.lease.holder != holder && t.lease.expires.After(t.now()) {
		return false, nil
	}
	t.lease.holder, t.lease.expires = holder, t.now().Add(time.Duration(secs)*time.Second)
	return true, nil
}

// view helpers for tests

func (d *fakeDB) bundle(kind string, version int64) (store.Bundle, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, b := range d.bundles {
		if b.Kind == kind && b.Version == version {
			return b, true
		}
	}
	return store.Bundle{}, false
}

func (d *fakeDB) bundlesOf(kind string) []store.Bundle {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []store.Bundle
	for _, b := range d.bundles {
		if b.Kind == kind {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

func (d *fakeDB) class(c string) store.UpdateClass {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.status[c]
}

func (d *fakeDB) openAlerts(kind string) []fakeAlert {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []fakeAlert
	for _, a := range d.alerts {
		if a.Open && a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}
