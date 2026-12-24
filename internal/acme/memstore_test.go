package acme

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// memStore is the Store of the tests: the rules of 3.2 that the issuer leans on (the partial unique index of open orders, the
// lowest free issue_slot, one transaction for the row and the end of the order) written out in memory, so a test fails when
// the issuer breaks a rule the real store would have enforced.
type memStore struct {
	mu        sync.Mutex
	settings  Settings
	accounts  map[CA]*Account
	domains   Domains
	orders    []*Order
	challenge map[uuid.UUID]*Challenge
	certs     []*CertRow
	sealed    map[uuid.UUID][]byte
	revs      map[uuid.UUID]*Revocation
	alerts    map[string]map[string]string
	caaSeen   map[certcheck.Kind]*time.Time
	caaFor    map[certcheck.Kind]string
	now       func() time.Time
	// failFinish makes FinishOrder return the error, to test a lost race.
	failFinish error
	// panicFinish makes FinishOrder panic, so nothing of the pass after the CA's answer can be relied on.
	panicFinish bool
	// settingsPanics makes the next calls of Settings panic: the one read of a pass that no step's guard covers.
	settingsPanics int
	// failListAccounts and failRaise make the two calls fail, to test an error before the CA is asked and one after a
	// waiting_node order was written.
	failListAccounts, failRaise error
	// failClose makes Close return the error, to test an error after FinishOrder committed.
	failClose error
	// honorCtx makes FinishOrder and UpdateOrder fail on a cancelled context as a real database call does; it is off by
	// default so the older tests keep their shape.
	honorCtx bool
	// blockFinish makes FinishOrder wait until its context ends, as a lock wait would, and then fail with the context error.
	blockFinish bool
	// failEnd makes the next UpdateOrder that ends an order (state failed) return the error once, as a database that is away
	// for the whole grace does.
	failEnd error
	// revReads and sweeps count the calls, for the cadences of 5.10.
	revReads, sweeps int
	// status is the certificate row of update_status; statusWrites counts the writes that changed it.
	status       ClassStatus
	statusWrites int
}

func (s *memStore) SaveStatus(_ context.Context, next ClassStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if out, changed := MergeStatus(s.status, next); changed {
		s.status = out
		s.statusWrites++
	}
	return nil
}

func newMemStore(now func() time.Time) *memStore {
	s := &memStore{
		accounts: map[CA]*Account{}, challenge: map[uuid.UUID]*Challenge{}, sealed: map[uuid.UUID][]byte{},
		revs: map[uuid.UUID]*Revocation{}, alerts: map[string]map[string]string{}, caaSeen: map[certcheck.Kind]*time.Time{}, caaFor: map[certcheck.Kind]string{}, now: now,
	}
	for _, ca := range AllCAs() {
		s.accounts[ca] = &Account{CA: ca, State: AccountNew}
	}
	s.settings = Settings{CA: LetsEncrypt}
	s.status = ClassStatus{State: ClassNever} // the default of the seeded row
	return s
}

func (s *memStore) Settings(context.Context) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settingsPanics > 0 {
		s.settingsPanics--
		panic("a row the reader cannot take")
	}
	st := s.settings
	st.CAAPanelSeen, st.CAAAdminSeen = s.caaSeen[certcheck.Panel], s.caaSeen[certcheck.Admin]
	st.CAAPanelFor, st.CAAAdminFor = s.caaFor[certcheck.Panel], s.caaFor[certcheck.Admin]
	return st, nil
}

func (s *memStore) SetCAASeen(_ context.Context, k certcheck.Kind, at *time.Time, seenFor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.caaSeen[k], s.caaFor[k] = at, seenFor
	return nil
}

func (s *memStore) ListAccounts(context.Context) ([]Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failListAccounts != nil {
		return nil, s.failListAccounts
	}
	var out []Account
	for _, ca := range AllCAs() {
		out = append(out, *s.accounts[ca])
	}
	return out, nil
}

func (s *memStore) SaveAccount(_ context.Context, read, next Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.accounts[next.CA]
	if !ok {
		return errors.New("no such account row")
	}
	c := MergeAccount(*cur, read, next)
	s.accounts[next.CA] = &c
	return nil
}

func (s *memStore) Sweep(_ context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweeps++
	var kept []*Order
	gone := map[uuid.UUID]bool{}
	for _, o := range s.orders {
		if !o.State.Open() && o.FinishedAt != nil && o.FinishedAt.Before(now.Add(-OrderKeep)) {
			gone[o.ID] = true
			continue
		}
		kept = append(kept, o)
	}
	s.orders = kept
	for id, c := range s.challenge {
		if gone[c.OrderID] || c.ExpiresAt.Before(now.Add(-ChallengeKeep)) {
			delete(s.challenge, id)
		}
	}
	return nil
}

func (s *memStore) ResetStuck(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.orders {
		if o.State == OrderPresenting || o.State == OrderValidating {
			o.State = OrderQueued
		}
	}
	return nil
}

func (s *memStore) NextOrder(_ context.Context, now time.Time) (Order, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *Order
	for _, o := range s.orders {
		ok := (o.State == OrderQueued || o.State == OrderWaitingNode) && !o.NextTryAt.After(now)
		if ok && (best == nil || o.CreatedAt.Before(best.CreatedAt)) {
			best = o
		}
	}
	if best == nil {
		return Order{}, false, nil
	}
	return *best, true, nil
}

func (s *memStore) RecentOrders(_ context.Context, since time.Time) ([]Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Order
	for _, o := range s.orders {
		if !o.CreatedAt.Before(since) || o.State.Open() || (o.FinishedAt != nil && !o.FinishedAt.Before(since)) {
			out = append(out, *o)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *memStore) CreateOrder(_ context.Context, n NewOrder) (uuid.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.orders {
		// The partial unique index: one open row per (kind, names, purpose = 'test').
		if o.State.Open() && o.Kind == n.Kind && sameNames(o.Names, n.Names) && (o.Purpose == PurposeTest) == (n.Purpose == PurposeTest) {
			return uuid.Nil, ErrOrderOpen
		}
	}
	id := uuid.Must(uuid.NewV7())
	s.orders = append(s.orders, &Order{ID: id, Kind: n.Kind, Purpose: n.Purpose, Names: n.Names, State: OrderQueued, RequestedBy: n.RequestedBy, CreatedAt: s.now(), NextTryAt: s.now()})
	return id, nil
}

func (s *memStore) order(id uuid.UUID) *Order {
	for _, o := range s.orders {
		if o.ID == id {
			return o
		}
	}
	return nil
}

func (s *memStore) UpdateOrder(ctx context.Context, id uuid.UUID, u OrderUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.honorCtx && ctx.Err() != nil {
		return ctx.Err()
	}
	o := s.order(id)
	if o == nil {
		return errors.New("no such order")
	}
	if u.State != nil && *u.State == OrderFailed && s.failEnd != nil {
		err := s.failEnd
		s.failEnd = nil
		return err
	}
	if o.State == OrderDone || o.State == OrderFailed {
		return ErrOrderEnded
	}
	if u.State != nil {
		o.State = *u.State
	}
	if u.CA != nil {
		o.CA = *u.CA
	}
	if u.ErrorCode != nil {
		o.ErrorCode = *u.ErrorCode
	}
	if u.ErrorDetail != nil {
		o.ErrorDetail = *u.ErrorDetail
	}
	if u.MissingNodes != nil {
		o.MissingNodes = *u.MissingNodes
	}
	if u.NextTryAt != nil {
		o.NextTryAt = *u.NextTryAt
	}
	if u.Finished != nil {
		t := *u.Finished
		o.FinishedAt = &t
	}
	return nil
}

func (s *memStore) activeIssued(kind certcheck.Kind) int {
	n := 0
	for _, c := range s.certs {
		if c.Kind == kind && c.Source == SourceIssued && c.State == "active" {
			n++
		}
	}
	return n
}

func (s *memStore) ActiveIssuedCount(_ context.Context, kind certcheck.Kind) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeIssued(kind), nil
}

func (s *memStore) FinishOrder(ctx context.Context, orderID uuid.UUID, c NewCert) (uuid.UUID, error) {
	if s.panicFinish {
		panic("a row the store cannot take")
	}
	if s.blockFinish {
		<-ctx.Done()
		return uuid.Nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.honorCtx && ctx.Err() != nil {
		return uuid.Nil, ctx.Err()
	}
	if s.failFinish != nil {
		return uuid.Nil, s.failFinish
	}
	o := s.order(orderID)
	if o == nil {
		return uuid.Nil, errors.New("no such order")
	}
	if !o.State.Open() {
		return uuid.Nil, ErrOrderEnded
	}
	used := map[int]bool{}
	for _, r := range s.certs {
		if r.Kind == c.Kind && r.Source == SourceIssued && r.State == "active" {
			used[r.IssueSlot] = true
		}
	}
	slot := 0
	for n := 1; n <= MaxActiveIssued; n++ {
		if !used[n] {
			slot = n
			break
		}
	}
	if slot == 0 {
		return uuid.Nil, ErrSlotsFull
	}
	id := uuid.Must(uuid.NewV7())
	s.certs = append(s.certs, &CertRow{ID: id, Kind: c.Kind, Source: SourceIssued, State: "active", ChainPEM: c.ChainPEM, ACMECA: c.CA, IssueSlot: slot, CreatedAt: s.now()})
	s.sealed[id] = c.SealedKey
	fin := s.now()
	// A done order carries no code of an earlier attempt, as the adapter writes it.
	o.State, o.CertID, o.FinishedAt, o.ErrorCode, o.ErrorDetail = OrderDone, &id, &fin, "", ""
	return id, nil
}

func (s *memStore) AddChallenge(_ context.Context, c NewChallenge) (uuid.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := uuid.Must(uuid.NewV7())
	s.challenge[id] = &Challenge{ID: id, OrderID: c.OrderID, FQDN: c.FQDN, Value: c.Value, CreatedAt: s.now(), ExpiresAt: c.ExpiresAt}
	return id, nil
}

func (s *memStore) Challenge(_ context.Context, id uuid.UUID) (Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.challenge[id]
	if !ok {
		return Challenge{}, errors.New("no such challenge")
	}
	return *c, nil
}

func (s *memStore) NodesNotSeen(_ context.Context, id uuid.UUID) ([]uuid.UUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uuid.UUID(nil), s.challenge[id].Needed...), nil
}

// ready plays the hub: it marks every challenge of the order ready.
func (s *memStore) ready(orderID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	for _, c := range s.challenge {
		if c.OrderID == orderID && c.ReadyAt == nil {
			c.ReadyAt = &t
		}
	}
}

func (s *memStore) Domains(context.Context) (Domains, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.domains, nil
}

func (s *memStore) CertRows(context.Context) ([]CertRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []CertRow
	for _, c := range s.certs {
		out = append(out, *c)
	}
	return out, nil
}

func (s *memStore) SetCertState(_ context.Context, id uuid.UUID, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.certs {
		if c.ID == id {
			c.State = state
			return nil
		}
	}
	return errors.New("no such certificate")
}

func (s *memStore) SetARIStart(_ context.Context, id uuid.UUID, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.certs {
		if c.ID == id {
			c.ARIStart = &at
		}
	}
	return nil
}

func (s *memStore) Revocations(_ context.Context, doneSince time.Time) ([]Revocation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revReads++
	var out []Revocation
	for _, r := range s.revs {
		if r.DoneAt == nil || r.DoneAt.After(doneSince) {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (s *memStore) UpdateRevocation(_ context.Context, r Revocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := r
	s.revs[r.CertID] = &c
	return nil
}

func (s *memStore) Raise(_ context.Context, _, kind, key string, params map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failRaise != nil {
		return s.failRaise
	}
	s.alerts[kind+"/"+key] = params
	return nil
}

func (s *memStore) Close(_ context.Context, kind, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failClose != nil {
		return s.failClose
	}
	delete(s.alerts, kind+"/"+key)
	return nil
}

func (s *memStore) hasAlert(kind, key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.alerts[kind+"/"+key]
	return ok
}

func (s *memStore) orderBy(purpose Purpose) *Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.orders) - 1; i >= 0; i-- {
		if s.orders[i].Purpose == purpose {
			c := *s.orders[i]
			return &c
		}
	}
	return nil
}

var _ Store = (*memStore)(nil)
