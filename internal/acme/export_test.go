package acme

import (
	"net/http"
	"time"

	"github.com/google/uuid"
)

// What the external test package (acme_test) needs from the inside: the in-memory store of the unit tests, so the contract
// suite runs the same rules against it and against the adapter over Postgres, and a lego connector that is pointed at the
// test CA. Neither is in a binary.

// MemStoreForTest is the in-memory store.
type MemStoreForTest = memStore

// NewMemStoreForTest returns an empty in-memory store with the three seeded accounts.
func NewMemStoreForTest(now func() time.Time) *MemStoreForTest { return newMemStore(now) }

// AdminAccepts is the admin's write of an acceptance of the terms (5.2).
func (s *memStore) AdminAccepts(ca CA, url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts[ca].AcceptedTermsURL = url
}

// Status is the certificate row of update_status.
func (s *memStore) Status() ClassStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// AgeOrder moves an ended order's times back by d.
func (s *memStore) AgeOrder(id uuid.UUID, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.order(id)
	o.CreatedAt = o.CreatedAt.Add(-d)
	if o.FinishedAt != nil {
		t := o.FinishedAt.Add(-d)
		o.FinishedAt = &t
	}
}

// AlertOpen says an alert of the kind and key is open.
func (s *memStore) AlertOpen(kind, key string) bool { return s.hasAlert(kind, key) }

// NewLegoConnectorForTest is NewLegoConnector with every CA pointed at one directory and reached through hc.
func NewLegoConnectorForTest(hc *http.Client, directory string) (Connector, error) {
	c, err := NewLegoConnector(hc)
	if err != nil {
		return nil, err
	}
	c.(*legoConnector).directory = func(CA) (string, bool) { return directory, true }
	return c, nil
}
