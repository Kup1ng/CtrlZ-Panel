package audit

import "github.com/google/uuid"

// The admin events of the catalogue routes (p6-catalog 15.1). They sit in a file of their own so that P6 adds events without touching the P1,
// P4 or P6 operations lists. A row names ids, closed words and counts: never a slug, a domain pattern, a note or a name of a source, because
// those are free text and an audit row holds none. The row of an override carries the target and the operation; the pattern it changed is in
// the override row itself, which the admin reads on the page.

// CatalogClassName is the class of a source (p6-catalog 5.1), which is all an audit row says of the source that was switched.
type CatalogClassName string

// The classes of the source registry.
const (
	CatalogClassFilters  CatalogClassName = "filters"
	CatalogClassServices CatalogClassName = "services"
	CatalogClassGeoIP    CatalogClassName = "geoip"
)

// ParseCatalogClass is the one way a text becomes a CatalogClassName; ok is false for anything that is not a member.
func ParseCatalogClass(s string) (CatalogClassName, bool) {
	c := CatalogClassName(s)
	return c, c.Valid()
}

// Valid reports membership.
func (c CatalogClassName) Valid() bool {
	return c == CatalogClassFilters || c == CatalogClassServices || c == CatalogClassGeoIP
}

// CatalogRequestKind is the kind of a request the admin made to the worker (catalog_requests.kind).
type CatalogRequestKind string

// The kinds.
const (
	CatalogRebuild      CatalogRequestKind = "rebuild"
	CatalogAccept       CatalogRequestKind = "accept"
	CatalogReject       CatalogRequestKind = "reject"
	CatalogReopen       CatalogRequestKind = "reopen"
	CatalogRestore      CatalogRequestKind = "restore"
	CatalogCheckDomains CatalogRequestKind = "check_domains"
)

// ParseCatalogRequestKind is the one way a text becomes a CatalogRequestKind; ok is false for anything that is not a member.
func ParseCatalogRequestKind(s string) (CatalogRequestKind, bool) {
	k := CatalogRequestKind(s)
	return k, k.Valid()
}

// Valid reports membership.
func (k CatalogRequestKind) Valid() bool {
	switch k {
	case CatalogRebuild, CatalogAccept, CatalogReject, CatalogReopen, CatalogRestore, CatalogCheckDomains:
		return true
	}
	return false
}

// CatalogOverrideTarget is the target of an override row (catalog_overrides.target).
type CatalogOverrideTarget string

// The targets.
const (
	CatalogTargetService       CatalogOverrideTarget = "service"
	CatalogTargetServiceDomain CatalogOverrideTarget = "service_domain"
	CatalogTargetAlias         CatalogOverrideTarget = "alias"
	CatalogTargetProtected     CatalogOverrideTarget = "protected"
	CatalogTargetNoRedirect    CatalogOverrideTarget = "no_redirect"
	CatalogTargetInfraDenylist CatalogOverrideTarget = "infra_denylist"
)

// ParseCatalogOverrideTarget is the one way a text becomes a CatalogOverrideTarget; ok is false for anything that is not a member.
func ParseCatalogOverrideTarget(s string) (CatalogOverrideTarget, bool) {
	t := CatalogOverrideTarget(s)
	return t, t.Valid()
}

// Valid reports membership.
func (t CatalogOverrideTarget) Valid() bool {
	switch t {
	case CatalogTargetService, CatalogTargetServiceDomain, CatalogTargetAlias, CatalogTargetProtected, CatalogTargetNoRedirect, CatalogTargetInfraDenylist:
		return true
	}
	return false
}

// CatalogOverrideOp is the operation of an override row (catalog_overrides.op).
type CatalogOverrideOp string

// The operations.
const (
	CatalogOpAdd    CatalogOverrideOp = "add"
	CatalogOpRemove CatalogOverrideOp = "remove"
	CatalogOpSet    CatalogOverrideOp = "set"
)

// ParseCatalogOverrideOp is the one way a text becomes a CatalogOverrideOp; ok is false for anything that is not a member.
func ParseCatalogOverrideOp(s string) (CatalogOverrideOp, bool) {
	o := CatalogOverrideOp(s)
	return o, o.Valid()
}

// Valid reports membership.
func (o CatalogOverrideOp) Valid() bool {
	return o == CatalogOpAdd || o == CatalogOpRemove || o == CatalogOpSet
}

type (
	// CatalogSourceSwitch records the switch of a source: its class and the switch as it stands after. The id of the source is in the registry,
	// and a class is enough for a person to read the row.
	CatalogSourceSwitch struct {
		Class   CatalogClassName `json:"class"`
		Enabled bool             `json:"enabled"`
	}
	// CatalogRequestQueue records a request to the worker: the kind and, for a decision on a revision, the revision. The note of a decision is
	// in the request row, not here.
	CatalogRequestQueue struct {
		Request  uuid.UUID          `json:"-"`
		Kind     CatalogRequestKind `json:"kind"`
		Revision uuid.UUID          `json:"revision_id"`
	}
	// CatalogOverrideAdd records one override row an admin wrote. Written once per row: a service with three domains is four rows.
	CatalogOverrideAdd struct {
		Override uuid.UUID             `json:"-"`
		Kind     CatalogOverrideTarget `json:"target"`
		Op       CatalogOverrideOp     `json:"op"`
	}
	// CatalogOverrideDelete records the removal of one override row (the undo of 16.1).
	CatalogOverrideDelete struct {
		Override uuid.UUID             `json:"-"`
		Kind     CatalogOverrideTarget `json:"target"`
		Op       CatalogOverrideOp     `json:"op"`
	}
)

func (CatalogSourceSwitch) Action() string   { return "catalog.source" }
func (CatalogRequestQueue) Action() string   { return "catalog.request" }
func (CatalogOverrideAdd) Action() string    { return "catalog.override_add" }
func (CatalogOverrideDelete) Action() string { return "catalog.override_delete" }

func (CatalogSourceSwitch) Target() string     { return "catalog_source" }
func (e CatalogRequestQueue) Target() string   { return idTarget("catalog_request", e.Request) }
func (e CatalogOverrideAdd) Target() string    { return idTarget("catalog_override", e.Override) }
func (e CatalogOverrideDelete) Target() string { return idTarget("catalog_override", e.Override) }

func (CatalogSourceSwitch) adminEvent()   {}
func (CatalogRequestQueue) adminEvent()   {}
func (CatalogOverrideAdd) adminEvent()    {}
func (CatalogOverrideDelete) adminEvent() {}
