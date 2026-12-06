// Package acme is the certificate issuer of the worker (p6-ops 5): accounts, orders, the TXT relay, renewal, revocation
// and the CAA check, on top of lego.
//
// It runs in `worker` alone, the one service with a route out. It never opens a database: everything it reads or writes
// goes through the Store of store.go, which the migration of O2 and the store methods of O2 implement. That seam is the
// whole of what this package asks of Postgres, so the issuer is tested here against a memory store, and against Pebble
// on GitHub (testdata/pebble_test.go.txt, which waits for the lab job that starts Pebble).
//
// The rules that hold the package together, each fixed by the spec:
//   - a key is made for each certificate in worker memory, sealed to the intake key of its kind and forgotten (5.1);
//   - the system accepts no CA terms by itself (5.2);
//   - lego never resolves a name: LEGO_DISABLE_CNAME_SUPPORT is set before it can run, its pre-check is replaced by the
//     relay's wait, and its logger is discarded (5.3);
//   - what a CA returns is judged by internal/certcheck like an upload before it is stored (5.5).
package acme

import (
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// CA is one of the compiled-in presets (5.1). A new CA is a release.
type CA string

// The three presets, which are the values of acme_accounts.ca.
const (
	LetsEncrypt        CA = "letsencrypt"
	LetsEncryptStaging CA = "letsencrypt_staging"
	ZeroSSL            CA = "zerossl"
)

// AllCAs lists the presets in the order of the seeded rows.
func AllCAs() []CA { return []CA{LetsEncrypt, LetsEncryptStaging, ZeroSSL} }

// Valid says c is a preset.
func (c CA) Valid() bool { return c == LetsEncrypt || c == LetsEncryptStaging || c == ZeroSSL }

// Purpose is acme_orders.purpose.
type Purpose string

// The purposes of an order.
const (
	PurposeIssue Purpose = "issue"
	PurposeRenew Purpose = "renew"
	PurposeTest  Purpose = "test"
)

// OrderState is acme_orders.state.
type OrderState string

// The states of an order (5.3).
const (
	OrderQueued      OrderState = "queued"
	OrderPresenting  OrderState = "presenting"
	OrderValidating  OrderState = "validating"
	OrderWaitingNode OrderState = "waiting_node"
	OrderDone        OrderState = "done"
	OrderFailed      OrderState = "failed"
)

// Open says the order is neither done nor failed.
func (s OrderState) Open() bool { return s != OrderDone && s != OrderFailed }

// AccountState is acme_accounts.state.
type AccountState string

// The states of an account (5.2).
const (
	AccountNew    AccountState = "new"
	AccountTerms  AccountState = "terms"
	AccountReady  AccountState = "ready"
	AccountFailed AccountState = "failed"
)

// Code is an error code of 5.3, 5.2 and 5.6. The same values are stored in acme_orders.error_code and, for an account,
// acme_accounts.error_code, and they are the `last_error` of the `certificate` class (6.6).
type Code string

// The codes of 5.3, 5.2 and 5.6.
const (
	CodeUnreachable      Code = "acme_unreachable"
	CodeRateLimited      Code = "acme_rate_limited"
	CodeValidationFailed Code = "acme_validation_failed"
	CodeTermsNeeded      Code = "acme_terms_needed"
	CodeEABNeeded        Code = "acme_eab_needed"
	CodeRefused          Code = "acme_refused"
	CodeResultInvalid    Code = "acme_result_invalid"
	CodeNamesUnwanted    Code = "names_unwanted"
	CodeSlotsFull        Code = "cert_slots_full"
	CodeCAAMissing       Code = "caa_missing"
	CodeNodesNotReady    Code = "nodes_not_ready"
	CodeNotReady         Code = "acme_not_ready"
	CodeIntakeMissing    Code = "intake_key_missing"
	CodeAccountLost      Code = "acme_account_lost"
)

// Limits of p6-ops 12.
const (
	// ChallengeLife is how long a challenge row is read by the hub (12: "Challenge life").
	ChallengeLife = 30 * time.Minute
	// NodeWait is how long Present waits for every NS node to answer the value before the order goes to waiting_node.
	NodeWait = 120 * time.Second
	// WaitingRetry is when a waiting_node order is tried again.
	WaitingRetry = time.Hour
	// OrderCheck is how often the worker looks for a due set.
	OrderCheck = time.Minute
	// OrderRetry is how long an order waits after an error that left it unfinished. The CA may have issued before the error;
	// asking again at the next Tick would issue again every few seconds and spend the duplicate-certificate limit.
	OrderRetry = 15 * time.Minute
	// FailurePause is the time after a failed order of a set in which no new one is made.
	FailurePause = 6 * time.Hour
	// AfterIssuePause is the time after an order that failed with acme_result_invalid (the CA issued and the result was
	// lost or refused) in which no new order is made for the set, unless a row of the set was revoked since. Each such order
	// costs up to two public certificates and Let's Encrypt allows 5 for one set of names in 7 days, so a fault that persists must
	// not spend that limit and lock the real renewal out. It equals the window of RecentOrders, which counts an order by its end as
	// well as its creation, so the planner sees the failure for the whole pause. An operator who has fixed the cause starts an order with :issue, which this pause does not touch.
	AfterIssuePause = 7 * 24 * time.Hour
	// RenewFailedAfter is how long a set must have failed for cert_renew_failed.
	RenewFailedAfter = 24 * time.Hour
	// DeactivateRetry is the retry of an account deactivation.
	DeactivateRetry = 15 * time.Minute
	// RevokeAfter is how long a revocation waits for a newer row before the CA is asked anyway (D31).
	RevokeAfter = time.Hour
	// RevokeRetry is the retry of a revocation the CA did not answer for.
	RevokeRetry = 6 * time.Hour
	// CAAUntilSeen and CAAAfterSeen are the cadence of the CAA check.
	CAAUntilSeen = 5 * time.Minute
	CAAAfterSeen = time.Hour
	// CAAFresh is how recent caa_*_seen_at must be for an automatic panel or admin certificate to be switched on.
	CAAFresh = 24 * time.Hour
	// ApplyLate is how long the row the worker would pick may stay unapplied before cert_apply_late.
	ApplyLate = 26 * time.Hour
	// ARICheck is how often the renewal information of a row is read.
	ARICheck = 24 * time.Hour
	// MaxActiveIssued is the number of active issued rows per kind (12).
	MaxActiveIssued = 32
	// MaxErrorDetail is the length of acme_orders.error_detail.
	MaxErrorDetail = 300
)

// Account is a row of acme_accounts as the worker sees it. KeyCT and EABHMACCT are sealed to acme_key and never leave
// this package's use of them.
type Account struct {
	CA                   CA
	KeyCT                []byte
	KidURL               string
	EABKid               string
	EABHMACCT            []byte
	TermsURL             string
	AcceptedTermsURL     string
	State                AccountState
	DeactivateRequested  *time.Time
	ErrorCode            Code
	AcceptedAt           *time.Time
	LastDeactivateFailed time.Time // kept by the worker in memory; the column set has no place for it
}

// Settings is the singleton acme_settings.
type Settings struct {
	Enabled      bool
	CA           CA
	AutoPanel    bool
	AutoAdmin    bool
	CAAPanelSeen *time.Time
	CAAAdminSeen *time.Time
}

// Domains is what the worker reads of domain_settings to know which name sets are wanted (5.1).
type Domains struct {
	// LiveZones are the zones that serve now, the placeholder excluded.
	LiveZones []string
	// CurrentZone is the zone that is not in transition, for the alert key `wildcard_prev`.
	CurrentZone string
	PanelHost   string
	AdminHost   string
	// AppliedPanelCert and AppliedAdminCert are applied_*_cert_id of domain_settings.
	AppliedPanelCert *uuid.UUID
	AppliedAdminCert *uuid.UUID
}

// Host returns the host of a panel or admin kind.
func (d Domains) Host(k certcheck.Kind) string {
	switch k {
	case certcheck.Panel:
		return d.PanelHost
	case certcheck.Admin:
		return d.AdminHost
	}
	return ""
}

// Source says where a certificate row came from (certificates.source).
type Source string

// The sources a row may have.
const (
	SourceUploaded Source = "uploaded"
	SourceIssued   Source = "issued"
	SourceNodeCA   Source = "node_ca"
	SourceZoneCA   Source = "zone_ca"
)

// CertRow is a row of certificates as the worker reads it. It never holds the sealed key: the worker has no S on it.
type CertRow struct {
	ID        uuid.UUID
	Kind      certcheck.Kind
	Source    Source
	State     string // active, retired, revoked
	ChainPEM  string
	ACMECA    CA
	ARIStart  *time.Time
	ARIAt     time.Time // when ari_start was last read; kept by the worker in memory
	IssueSlot int
	CreatedAt time.Time
}

// Order is a row of acme_orders.
type Order struct {
	ID           uuid.UUID
	CA           CA
	Kind         certcheck.Kind
	Purpose      Purpose
	Names        []string
	State        OrderState
	ErrorCode    Code
	ErrorDetail  string
	MissingNodes []uuid.UUID
	CertID       *uuid.UUID
	RequestedBy  *uuid.UUID
	CreatedAt    time.Time
	FinishedAt   *time.Time
	NextTryAt    time.Time
}

// Challenge is a row of acme_challenges. The hub reads it and writes Needed and ReadyAt.
type Challenge struct {
	ID        uuid.UUID
	OrderID   uuid.UUID
	FQDN      string
	Value     string
	CreatedAt time.Time
	ExpiresAt time.Time
	Needed    []uuid.UUID
	ReadyAt   *time.Time
}

// Revocation is a row of certificate_revocations.
type Revocation struct {
	CertID    uuid.UUID
	Reason    RevokeReason
	CreatedAt time.Time
	NextTryAt time.Time
	DoneAt    *time.Time
	ErrorCode Code
}

// RevokeReason is certificate_revocations.reason, with the RFC 5280 code the CA is sent.
type RevokeReason string

// The three reasons.
const (
	ReasonKeyCompromise RevokeReason = "key_compromise"
	ReasonSuperseded    RevokeReason = "superseded"
	ReasonCessation     RevokeReason = "cessation"
)

// RFC5280 is the reasonCode of the reason: 1 keyCompromise, 4 superseded, 5 cessationOfOperation.
func (r RevokeReason) RFC5280() uint {
	switch r {
	case ReasonKeyCompromise:
		return 1
	case ReasonSuperseded:
		return 4
	}
	return 5
}
