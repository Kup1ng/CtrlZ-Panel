// Package acme is the certificate issuer of the worker (p6-ops 5): accounts, orders, the TXT relay, renewal, revocation
// and the CAA check, on top of lego.
//
// It runs in `worker` alone, the one service with a route out. It never opens a database: everything it reads or writes
// goes through the Store of store.go, which internal/acme/acmestore implements over internal/store. That seam is the
// whole of what this package asks of Postgres, so the issuer is tested here against a memory store, the adapter against
// Postgres with the same cases, and an issue and a renewal end to end against Pebble run inside the test.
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

// ParseCA returns the preset a stored text names; false for any other text, the empty one of an order not yet tried too.
func ParseCA(s string) (CA, bool) {
	c := CA(s)
	if !c.Valid() {
		return "", false
	}
	return c, true
}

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
	CodeCNAMEMissing     Code = "cname_missing"
	CodeNodesNotReady    Code = "nodes_not_ready"
	CodeNotReady         Code = "acme_not_ready"
	CodeIntakeMissing    Code = "intake_key_missing"
	CodeAccountLost      Code = "acme_account_lost"
	// The two below are never stored in an order or an account: they name, in the params of an alert, what the alert is about.
	CodeTermsChanged      Code = "acme_terms_changed"
	CodeAccountDeactivate Code = "account_deactivate"
)

// Valid reports membership of the closed set. A row or an alert may hold these values and no other.
func (c Code) Valid() bool {
	switch c {
	case CodeUnreachable, CodeRateLimited, CodeValidationFailed, CodeTermsNeeded, CodeEABNeeded, CodeRefused, CodeResultInvalid,
		CodeNamesUnwanted, CodeSlotsFull, CodeCAAMissing, CodeCNAMEMissing, CodeNodesNotReady, CodeNotReady, CodeIntakeMissing, CodeAccountLost,
		CodeTermsChanged, CodeAccountDeactivate:
		return true
	}
	return false
}

// ParseCode returns the code a stored text names; false for any other text.
func ParseCode(s string) (Code, bool) {
	c := Code(s)
	if !c.Valid() {
		return "", false
	}
	return c, true
}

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
	// ReorderFloor is the time after a done order of a set in which no new one is made, while the certificate of that order is
	// still in service and no row of the set was revoked since. A certificate that is due again that soon means a wrong panel clock or a wrong ARI answer: every new one is due at
	// once, so without the floor the planner would order each minute until every issue slot is taken, and the real renewal
	// would then find none. Such orders are renewals, which the CA's rate limits may not stop. `:issue` does not wait.
	ReorderFloor = 24 * time.Hour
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
	// RevokeCheck is how often the revocations are read between the events that make the issuer read them at once: every read
	// takes connections of a pool of four.
	RevokeCheck = time.Minute
	// SweepEvery, OrderKeep and ChallengeKeep are the retention of 5.10 item 1. An ended order is what the pauses and the
	// history read, so it stays for half a year; an expired challenge is read by nobody and stays a day for the operator.
	SweepEvery    = time.Hour
	OrderKeep     = 180 * 24 * time.Hour
	ChallengeKeep = 24 * time.Hour
)

// MergeAccount is the rule of a worker's write of an account (5.10 item 2). cur is the row as it is now, held under a lock;
// read is the row as the issuer read it before it asked the CA; next is what the issuer wants the row to be. The admin writes
// accepted_terms_url and deactivate_requested_at too, and a call to a CA takes minutes: of those two, one the issuer did not
// change stays as it is now, and one it changed is written only while the row still holds what was read. The EAB fields and the
// time of the acceptance are the admin's alone. Everything else is next's.
func MergeAccount(cur, read, next Account) Account {
	out := next
	out.AcceptedTermsURL = cur.AcceptedTermsURL
	if next.AcceptedTermsURL != read.AcceptedTermsURL && cur.AcceptedTermsURL == read.AcceptedTermsURL {
		out.AcceptedTermsURL = next.AcceptedTermsURL
	}
	out.DeactivateRequested = cur.DeactivateRequested
	if !sameStored(next.DeactivateRequested, read.DeactivateRequested) && sameStored(cur.DeactivateRequested, read.DeactivateRequested) {
		out.DeactivateRequested = next.DeactivateRequested
	}
	out.EABKid, out.EABHMACCT, out.AcceptedAt = cur.EABKid, cur.EABHMACCT, cur.AcceptedAt
	return out
}

// sameStored compares two times as the database keeps them, to the microsecond.
func sameStored(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Truncate(time.Microsecond).Equal(b.Truncate(time.Microsecond))
}

// ClassState is update_status.state as the issuer writes it for the class `certificate`.
type ClassState string

// The states, in the order they are judged: the first that holds is the row's (5.10 item 7).
const (
	ClassStale   ClassState = "stale"
	ClassOff     ClassState = "off"
	ClassFailing ClassState = "failing"
	ClassNever   ClassState = "never"
	ClassOK      ClassState = "ok"
)

// ClassStatus is the worker's columns of the `certificate` row of update_status (5.10 item 7). The version and release columns
// of the other classes stay empty for it, and `enabled` is not the worker's.
type ClassStatus struct {
	State ClassState
	// Online says the gate of 5.4 is open.
	Online bool
	// LastOKAt is when the newest issued row was stored, never a run that issued nothing.
	LastOKAt *time.Time
	// LastTryAt is when a CA was last asked for an order, or for a directory while there is no account.
	LastTryAt *time.Time
	NextTryAt *time.Time
	Failures  int
	LastError Code
}

// MergeStatus is the rule of the write: cur is the row as it is, next what the issuer judged. A restarted worker has asked no CA
// yet, so an older or absent last try does not replace the stored one. changed false means nothing is to be written.
func MergeStatus(cur, next ClassStatus) (out ClassStatus, changed bool) {
	if cur.LastTryAt != nil && (next.LastTryAt == nil || next.LastTryAt.Before(*cur.LastTryAt)) {
		next.LastTryAt = cur.LastTryAt
	}
	same := cur.State == next.State && cur.Online == next.Online && cur.Failures == next.Failures && cur.LastError == next.LastError &&
		sameStored(cur.LastOKAt, next.LastOKAt) && sameStored(cur.LastTryAt, next.LastTryAt) && sameStored(cur.NextTryAt, next.NextTryAt)
	return next, !same
}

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
	Enabled   bool
	CA        CA
	AutoPanel bool
	AutoAdmin bool
	Sightings
}

// Slot is one of the three public hosts whose records the worker looks up (p6-ops 5.11 item 1). The claim host has no switch and no kind of its own:
// the panel's certificate names it.
type Slot uint8

// The slots. SlotSightings.Of finds the sighting of one.
const (
	SlotPanel Slot = iota
	SlotClaim
	SlotAdmin
)

// Kind is the kind of the certificate that names the host of the slot.
func (s Slot) Kind() certcheck.Kind {
	if s == SlotAdmin {
		return certcheck.Admin
	}
	return certcheck.Panel
}

// slotsOf are the hosts one certificate of a web kind names, in the order of certcheck.HostNames.
func slotsOf(k certcheck.Kind) []Slot {
	switch k {
	case certcheck.Panel:
		return []Slot{SlotPanel, SlotClaim}
	case certcheck.Admin:
		return []Slot{SlotAdmin}
	}
	return nil
}

// Sighting is when the worker last saw the two records of one host: the CAA set of 5.6 and the CNAME of its challenge name.
type Sighting struct {
	CAA, CNAME *time.Time
	// OtherCNAME says a CNAME to another name stood there at the last answered look. CNAME is nil then, as it is with none, and the two must
	// not read alike: the CAA records may be removed only once no CNAME at all stands (5.11 item 7).
	OtherCNAME bool
}

// SlotSightings are the sightings of the three hosts. Three named fields and not an array: a crash that the runtime reports as a throw prints every word
// of an array argument (internal/lint, TestNoFunctionTakesAnArrayByValue). Not a slice either: checkRecords compares Sightings with ==.
type SlotSightings struct{ Panel, Claim, Admin Sighting }

// Of is the sighting of a slot, to read or to write. A number that is no slot is a mistake in the program.
func (s *SlotSightings) Of(slot Slot) *Sighting {
	switch slot {
	case SlotPanel:
		return &s.Panel
	case SlotClaim:
		return &s.Claim
	case SlotAdmin:
		return &s.Admin
	}
	panic("acme: no such slot")
}

// Sightings are the worker's columns of acme_settings. Each time and mark is of something, stored beside it, and counts only while that is still what
// is meant (p6-ops 5.6, 5.11 item 2): after a change of a host, of the zone, of the account or of the CA's directory the old records say nothing about
// the new name. The claim host is a name of the panel's certificate, so its sighting goes with the panel's.
type Sightings struct {
	Seen SlotSightings
	// PanelFor and AdminFor are what the sightings of each web kind were made for.
	PanelFor, AdminFor SeenFor
	// CheckedAt is the last look that got an answer.
	CheckedAt *time.Time
}

// SeenFor is what the sightings of one web kind were made for.
type SeenFor struct {
	// CAA is certcheck.CAASubject of the CAA times: the names and the account. Empty with no CAA time.
	CAA string
	// CNAME is certcheck.CNAMESubject of the CNAME times and marks: the names and the zone. Empty until a look got an answer.
	CNAME string
}

// For is what the sightings of a web kind were made for.
func (s Sightings) For(k certcheck.Kind) SeenFor {
	if k == certcheck.Admin {
		return s.AdminFor
	}
	return s.PanelFor
}

func (s *Sightings) setFor(k certcheck.Kind, made SeenFor) {
	if k == certcheck.Admin {
		s.AdminFor = made
		return
	}
	s.PanelFor = made
}

// At is the sighting of a slot that counts now, for the hosts and the zone d names and the letsencrypt account at kid: a CAA time only while it was
// seen for these names bound to this account, a CNAME time or mark only while it was looked up for these names and this zone.
func (s Sightings) At(slot Slot, d Domains, kid string) Sighting {
	k := slot.Kind()
	made, got := s.For(k), *s.Seen.Of(slot)
	var out Sighting
	if certcheck.Counts(made.CAA, certcheck.CAASubject(k, d.Host(k), kid)) {
		out.CAA = got.CAA
	}
	if certcheck.Counts(made.CNAME, certcheck.CNAMESubject(k, d.Host(k), d.CurrentZone)) {
		out.CNAME, out.OtherCNAME = got.CNAME, got.OtherCNAME
	}
	return out
}

// Domains is what the worker reads of domain_settings to know which name sets are wanted (5.1).
type Domains struct {
	// LiveZones are the zones that serve now, the placeholder excluded.
	LiveZones []string
	// CurrentZone is the zone that is not in transition, for the alert key `wildcard_prev`.
	CurrentZone string
	PanelHost   string
	AdminHost   string
	// AppliedPanelCert, AppliedAdminCert and AppliedClaimCert are applied_*_cert_id of domain_settings. The claim page's is a row of
	// the panel kind, which can be another than the panel host's.
	AppliedPanelCert *uuid.UUID
	AppliedAdminCert *uuid.UUID
	AppliedClaimCert *uuid.UUID
	// ChosenPanel and ChosenAdmin are the uploaded row of each kind the owner chose to serve, and when that choice last changed (5.11 item 3).
	ChosenPanel Choice
	ChosenAdmin Choice
}

// Choice is one pinned_*_cert_id of domain_settings with its pinned_*_at. A nil ID is the automatic rule; At is kept after the choice is cleared.
type Choice struct {
	ID *uuid.UUID
	At *time.Time
}

// Chosen is the owner's choice for a web kind; the zero Choice for any other.
func (d Domains) Chosen(k certcheck.Kind) Choice {
	switch k {
	case certcheck.Panel:
		return d.ChosenPanel
	case certcheck.Admin:
		return d.ChosenAdmin
	}
	return Choice{}
}

// SlotHost is the host of a slot, "" while it is unknown.
func (d Domains) SlotHost(s Slot) string {
	switch {
	case s == SlotAdmin:
		return d.AdminHost
	case d.PanelHost == "":
		return ""
	case s == SlotClaim:
		return certcheck.ClaimHost(d.PanelHost)
	}
	return d.PanelHost
}

// Applied is the certificate the apply step last recorded for the host of a slot.
func (d Domains) Applied(s Slot) *uuid.UUID {
	switch s {
	case SlotPanel:
		return d.AppliedPanelCert
	case SlotClaim:
		return d.AppliedClaimCert
	}
	return d.AppliedAdminCert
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
