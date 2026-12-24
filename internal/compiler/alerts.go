package compiler

import (
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
)

// Reason is why the compiler raises an alert. A closed set, because an alert's params reach the admin page and a
// log line carries them: no text of a rule, a name or an error is in either.
type Reason string

// The reasons.
const (
	ReasonProfile         Reason = "profile_failed"        // a profile did not compile, or a tenant could not be read or compiled; its Endpoints keep the stacks they had (one with no record gets none), and the tenant is tried again
	ReasonSchedule        Reason = "schedule_failed"       // an Endpoint's zone is unknown; it keeps the schedule it had
	ReasonClientsCut      Reason = "clients_cut"           // an Endpoint has more clients than one record may carry
	ReasonAuthorizedCut   Reason = "authorized_cut"        // an Endpoint has more authorized prefixes than one record may carry
	ReasonPrefix          Reason = "prefix_refused"        // a stored prefix could not be written to the wire
	ReasonClaim           Reason = "claim_refused"         // a stored claim could not be written to the wire
	ReasonPairTable       Reason = "pair_table_refused"    // the membership gave a table the validator refuses; the last table stands
	ReasonMajorGate       Reason = "major_gate"            // an entry would carry a format major a node has not reported it can apply
	ReasonRecordCap       Reason = "record_cap"            // one batch is larger than an entry may be and was cut
	ReasonLoad            Reason = "load_failed"           // the log or an artifact could not be read when the lease was taken
	ReasonCatalog         Reason = "catalog_refused"       // the current catalog reference does not validate; the one in force stands
	ReasonChain           Reason = "chain_broken"          // the log read at the lease does not chain
	ReasonCommit          Reason = "commit_failed"         // an entry could not be written
	ReasonOrphanSweep     Reason = "orphan_sweep"          // records of no tenant were taken out of the log
	ReasonGCStuck         Reason = "blob_gc_held"          // a blob waits for a node that has not applied a later entry
	ReasonEntryTooLarge   Reason = "entry_too_large"       // a single record batch does not fit one entry
	ReasonRecordInvalid   Reason = "record_invalid"        // a record the validator refuses was left out of an entry
	ReasonFreeDNS         Reason = "free_dns_refused"      // the free DNS settings do not validate; the value in force stands
	ReasonArtifacts       Reason = "artifact_write_failed" // the artifact store refused a blob file; the tenant keeps the stacks it had and is tried again
	ReasonBlockPage       Reason = "block_page_refused"    // a block page row did not validate or is too large; its profile shows the default page
	ReasonLogRestart      Reason = "log_restart_failed"    // the log restart after a restore could not be written (p7-admin-ops 9.8); the flag stays and the next pass tries again
	ReasonLogRestartClock Reason = "log_restart_clock"     // the clock is not above the head floor of a restore: the new log starts above the floor all the same
	ReasonCatalogMissing  Reason = "catalog_missing"       // no service catalogue is current while a tenant has a service or filter switched on: the setting is saved and acts on nothing (D99)
)

// logUnit names the unit that kept a panic: a closed type so a log line can carry it.
type logUnit string

const (
	unitPass   logUnit = "pass"
	unitTenant logUnit = "tenant"
)

// Valid reports membership.
func (u logUnit) Valid() bool { return u == unitPass || u == unitTenant }

// Valid reports membership.
func (r Reason) Valid() bool {
	switch r {
	case ReasonProfile, ReasonSchedule, ReasonClientsCut, ReasonAuthorizedCut, ReasonPrefix, ReasonClaim, ReasonPairTable, ReasonMajorGate,
		ReasonRecordCap, ReasonLoad, ReasonCatalog, ReasonChain, ReasonCommit, ReasonOrphanSweep, ReasonGCStuck, ReasonEntryTooLarge, ReasonRecordInvalid, ReasonFreeDNS, ReasonArtifacts, ReasonBlockPage, ReasonCatalogMissing, ReasonLogRestart, ReasonLogRestartClock:
		return true
	}
	return false
}

// String is the text of the reason.
func (r Reason) String() string { return string(r) }

// AlertKind is the kind of every alert of the compiler but one.
const AlertKind = "compiler"

// KindCatalogFailed is the kind of the alert for a catalog reference the validator refuses (p6-catalog 6.6). It is the worker's to close,
// at the next release, with the key keyRelease.
const KindCatalogFailed = "catalog_failed"

// keyPart is a closed key part of one value.
type keyPart string

// keyRelease is the key of the alerts that belong to the release of a catalogue.
const keyRelease keyPart = "release"

func (k keyPart) String() string { return string(k) }

// Valid says the part is the one value there is.
func (k keyPart) Valid() bool { return k == keyRelease }

// alertParams is the params of an alert about no tenant in particular, or about a tenant and no one profile of it: the reason only,
// beside the tenant id of the profile alerts below.
type alertParams struct {
	Reason Reason `json:"reason"`
}

// tenantParams names the tenant a profile_failed alert is about when it is about no one profile: the tenant could not be read or
// compiled at all.
type tenantParams struct {
	Reason Reason    `json:"reason"`
	Tenant uuid.UUID `json:"tenant_id"`
}

// profileParams names the account, the profile and why. The ids are opaque and Cause is a closed word: no name of the profile and
// no suffix of its rules is in an alert.
type profileParams struct {
	Reason  Reason        `json:"reason"`
	Tenant  uuid.UUID     `json:"tenant_id"`
	Profile uuid.UUID     `json:"profile_id"`
	Cause   ProfileReason `json:"cause"`
}

// Alert is one alert a pass wants raised. Tenant is Nil for one that is about the log and not a tenant. Profile and Cause are set
// for the alert of one profile that did not compile, so that each has its own alert.
type Alert struct {
	Reason  Reason
	Tenant  uuid.UUID
	Profile uuid.UUID
	Cause   ProfileReason
}

// key is the dedupe key of the alert: one open alert for a reason and a tenant, and for a profile.
func (a Alert) key() closed.Key {
	switch {
	case a.Tenant == uuid.Nil:
		return closed.NewKey(a.Reason)
	case a.Profile == uuid.Nil:
		return closed.NewKey(a.Reason, closed.ID(a.Tenant))
	}
	return closed.NewKey(a.Reason, closed.ID(a.Tenant), closed.ID(a.Profile))
}

func (a Alert) params() closed.Params {
	var v any = alertParams{Reason: a.Reason}
	switch {
	case a.Profile != uuid.Nil:
		v = profileParams{Reason: a.Reason, Tenant: a.Tenant, Profile: a.Profile, Cause: a.Cause}
	case a.Reason == ReasonProfile && a.Tenant != uuid.Nil:
		v = tenantParams{Reason: a.Reason, Tenant: a.Tenant}
	}
	p, err := closed.NewParams(v)
	if err != nil {
		return closed.Params{}
	}
	return p
}
