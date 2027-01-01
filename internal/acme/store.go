package acme

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The seam to Postgres. internal/acme/acmestore satisfies these interfaces over internal/store, running as ctrlz_worker
// (p6-ops 3.2, 5.10 item 1); this package asks for nothing else. Each method is one transaction in the real store, and the grants
// of 3.2 are the boundary: nothing here widens them. A method that needs a lock follows the order of 3.2 (`nodes`,
// `acme_settings`, `acme_accounts`, `acme_orders`, `acme_challenges`, `acme_challenge_acks`, `certificates`,
// `certificate_revocations`), and an alert has a transaction of its own because `alerts` ranks below the band.

// ErrOrderOpen is CreateOrder's answer when the partial unique index of acme_orders holds an open order for the same
// (kind, names, purpose = 'test').
var ErrOrderOpen = errors.New("acme: an order for these names is open")

// ErrOrderEnded is UpdateOrder's answer for an order that is done or failed: an ended order is never rewritten, so a late
// error path cannot turn the order of a stored certificate into a failure.
var ErrOrderEnded = errors.New("acme: the order has ended")

// ErrSlotsFull is FinishOrder's answer when no issue_slot of the kind is free.
var ErrSlotsFull = errors.New("acme: every issue slot of the kind is taken")

// NewOrder is what the renewal loop (and, through the admin's INSERT, `:issue`) creates.
type NewOrder struct {
	Kind        certcheck.Kind
	Purpose     Purpose
	Names       []string
	RequestedBy *uuid.UUID
}

// OrderUpdate changes an order. A nil field is left as it is.
type OrderUpdate struct {
	State        *OrderState
	CA           *CA
	ErrorCode    *Code
	ErrorDetail  *string
	MissingNodes *[]uuid.UUID
	NextTryAt    *time.Time
	Finished     *time.Time
}

// NewCert is the row FinishOrder inserts: source issued, state active, in the lowest free issue_slot.
type NewCert struct {
	Kind     certcheck.Kind
	ChainPEM string
	// SealedKey is the HPKE seal of the PKCS #8 key to the intake key of the kind (intakeseal), 8 KiB at most.
	SealedKey []byte
	Names     []string
	NotBefore time.Time
	NotAfter  time.Time
	CA        CA
}

// NewChallenge is the row Present inserts.
type NewChallenge struct {
	OrderID   uuid.UUID
	FQDN      string
	Value     string
	ExpiresAt time.Time
}

// Accounts is acme_accounts and acme_settings.
type Accounts interface {
	Settings(ctx context.Context) (Settings, error)
	// SaveSightings writes what the records check saw of the three hosts: every caa_*_seen_at and cname_*_seen_at (nil clears it), what those of each
	// kind were made for (caa_*_seen_for and cname_*_seen_for, "" is NULL), the cname_*_other marks and dns_checked_at. The worker is the only writer
	// of those columns, and the lease holds one worker.
	SaveSightings(ctx context.Context, s Sightings) error
	// ListAccounts returns the three rows.
	ListAccounts(ctx context.Context) ([]Account, error)
	// SaveAccount writes the columns of 3.2 item 2 that the worker may update (key_ct, kid_url, terms_url,
	// accepted_terms_url, state, deactivate_requested_at, error_code) from next, under a lock of the row and by the rule of
	// MergeAccount, so that an acceptance or a request the admin made since read was read is not lost. The row of a CA that is
	// not seeded is an error.
	SaveAccount(ctx context.Context, read, next Account) error
}

// Orders is acme_orders, acme_challenges and the certificate insert that ends an order.
type Orders interface {
	// ResetStuck sets an order left in presenting or validating back to queued (5.3 step 1, at start). It leaves next_try_at
	// alone, and error_code and error_detail too: the issuer holds an order that failed after the CA issued and marks it, and the
	// hold and the mark must outlive the reset.
	ResetStuck(ctx context.Context) error
	// NextOrder returns the oldest order that is queued or waiting_node and whose next_try_at is null or passed. An order
	// the issuer cannot run now (a closed gate, a CAA query with no answer) gets a later next_try_at (Issuer.hold), so it
	// never stands in front of the orders behind it.
	NextOrder(ctx context.Context, now time.Time) (Order, bool, error)
	// RecentOrders returns every order that is not done or failed, whatever its age, and the others created or finished
	// since the time, the newest first, for the pause and the alert of 5.4. The pauses count from the end of an order, and an
	// order held for days ends long after it was created, so the end counts for the window too. An order that waits for a node or a gate for longer
	// than the window must stay in it, or its alert would close and a second order would be made for the same names.
	RecentOrders(ctx context.Context, since time.Time) ([]Order, error)
	// CreateOrder inserts a queued order. ErrOrderOpen when the unique index says so.
	CreateOrder(ctx context.Context, o NewOrder) (uuid.UUID, error)
	// UpdateOrder changes nothing and returns ErrOrderEnded for an order that is done or failed.
	UpdateOrder(ctx context.Context, id uuid.UUID, u OrderUpdate) error
	// FinishOrder locks the order, inserts the certificate row in the lowest free issue_slot and ends the order done, in
	// one transaction (5.3 step 8). ErrSlotsFull when no slot is free. The error of a lost race with the order's end is
	// returned as it is and the certificate is not inserted.
	FinishOrder(ctx context.Context, orderID uuid.UUID, c NewCert) (uuid.UUID, error)
	// ActiveIssuedCount is the number of active issued rows of the kind, for cert_slots_full before the CA is asked.
	ActiveIssuedCount(ctx context.Context, kind certcheck.Kind) (int, error)
	AddChallenge(ctx context.Context, c NewChallenge) (uuid.UUID, error)
	Challenge(ctx context.Context, id uuid.UUID) (Challenge, error)
	// NodesNotSeen returns the nodes of needed that have no seen_at for the challenge, for missing_nodes.
	NodesNotSeen(ctx context.Context, id uuid.UUID) ([]uuid.UUID, error)
}

// Certs is certificates and certificate_revocations.
type Certs interface {
	Domains(ctx context.Context) (Domains, error)
	// CertRows returns every row of kind wildcard, panel and admin of source issued or uploaded, active and not, without
	// any sealed key. At most 400 rows (the apply step's own ceiling is the same).
	CertRows(ctx context.Context) ([]CertRow, error)
	// SetCertState sets state on a row of those kinds: retired, or revoked (which the CA's answer decides).
	SetCertState(ctx context.Context, id uuid.UUID, state string) error
	// SetARIStart writes ari_start.
	SetARIStart(ctx context.Context, id uuid.UUID, at time.Time) error
	// Revocations returns the rows of certificate_revocations that are not done, and those done since the time.
	Revocations(ctx context.Context, doneSince time.Time) ([]Revocation, error)
	UpdateRevocation(ctx context.Context, r Revocation) error
}

// Alerts is the worker's use of `alerts`: AlertOnce to raise, ctrlz_fn.worker_alert_close to close (3.2 item 8). The
// key is the closed text of 6.6, and params are the key, version and code the alert names.
type Alerts interface {
	Raise(ctx context.Context, severity, kind, key string, params map[string]string) error
	Close(ctx context.Context, kind, key string) error
}

// Leaser is lease `acme` of `leases`: one worker runs the issuer at a time. Acquire returns a release function and a channel
// that is closed when the lease is lost (its TTL lapsed under a stalled database, say), or ok false when another holds it.
// A nil lost channel is a lease that cannot be lost. Run stops the pass in flight when it is closed, because a second
// worker may already hold the lease and would otherwise order the same names beside the first.
//
// The wiring must set the lease TTL above 2 x StoreGrace (the two store-write steps after the CA issued, order.go) plus the
// time the lost-lease watch needs to notice. A pass that lost the lease may keep writing its mark and hold for that long, and
// a new holder resets an order that is still presenting and has no hold, which would order the same names a second time.
type Leaser interface {
	Acquire(ctx context.Context) (release func(), lost <-chan struct{}, ok bool, err error)
}

// Retention removes what is over (5.10 item 1).
type Retention interface {
	// Sweep removes, in bounded batches, the orders that finished OrderKeep before now and the challenges that expired
	// ChallengeKeep before now.
	Sweep(ctx context.Context, now time.Time) error
}

// Status is the row of update_status for the class `certificate`, which the issuer owns (5.10 item 7).
type Status interface {
	// SaveStatus writes the row by the rule of MergeStatus, and nothing when no value differs. The row is seeded by the
	// migration; its absence is an error.
	SaveStatus(ctx context.Context, next ClassStatus) error
}

// Store is everything the issuer reads and writes.
type Store interface {
	Accounts
	Orders
	Certs
	Alerts
	Retention
	Status
}
