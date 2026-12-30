package audit

import "github.com/google/uuid"

// The admin events of the P6 operations routes (p6-ops 3.2 item 7, 10.1). They sit in a file of their own so that P6 adds events without touching
// the P1, P4 or P4b lists. A row names ids, closed words and counts: never a file name, a hash of a file, a URL, a key id, a terms link, an EAB
// value or the name of a certificate.

// UpdateClassName is one of the ten update classes of p6-ops 6.1.
type UpdateClassName string

// The classes.
const (
	ClassFilters     UpdateClassName = "filters"
	ClassServices    UpdateClassName = "services"
	ClassGeoIP       UpdateClassName = "geoip"
	ClassDNSRoot     UpdateClassName = "dnsroot"
	ClassXray        UpdateClassName = "xray"
	ClassUnbound     UpdateClassName = "unbound"
	ClassNode        UpdateClassName = "node"
	ClassPanel       UpdateClassName = "panel"
	ClassOS          UpdateClassName = "os"
	ClassCertificate UpdateClassName = "certificate"
)

// ParseUpdateClass is the one way a text becomes an UpdateClassName; ok is false for anything that is not a member.
func ParseUpdateClass(s string) (UpdateClassName, bool) {
	c := UpdateClassName(s)
	return c, c.Valid()
}

// Valid reports membership.
func (c UpdateClassName) Valid() bool {
	switch c {
	case ClassFilters, ClassServices, ClassGeoIP, ClassDNSRoot, ClassXray, ClassUnbound, ClassNode, ClassPanel, ClassOS, ClassCertificate:
		return true
	}
	return false
}

// BundleKindName is a kind of a bundle row (p6-ops 3.2 item 3): the eight an admin can name.
type BundleKindName string

// The kinds.
const (
	BundleFilters  BundleKindName = "filters"
	BundleServices BundleKindName = "services"
	BundleGeoIP    BundleKindName = "geoip"
	BundleDNSRoot  BundleKindName = "dnsroot"
	BundleXray     BundleKindName = "xray"
	BundleUnbound  BundleKindName = "unbound"
	BundleNode     BundleKindName = "node"
	BundleOSDebs   BundleKindName = "os_debs"
)

// ParseBundleKind is the one way a text becomes a BundleKindName; ok is false for anything that is not a member.
func ParseBundleKind(s string) (BundleKindName, bool) {
	k := BundleKindName(s)
	return k, k.Valid()
}

// Valid reports membership.
func (k BundleKindName) Valid() bool {
	switch k {
	case BundleFilters, BundleServices, BundleGeoIP, BundleDNSRoot, BundleXray, BundleUnbound, BundleNode, BundleOSDebs:
		return true
	}
	return false
}

// AcmeCA is an ACME account row of p6-ops 3.2 item 2: the two presets and the staging account of the test orders.
type AcmeCA string

// The accounts.
const (
	AcmeLetsEncrypt AcmeCA = "letsencrypt"
	AcmeStaging     AcmeCA = "letsencrypt_staging"
	AcmeZeroSSL     AcmeCA = "zerossl"
)

// ParseAcmeCA is the one way a text becomes an AcmeCA; ok is false for anything that is not a member.
func ParseAcmeCA(s string) (AcmeCA, bool) {
	c := AcmeCA(s)
	return c, c.Valid()
}

// Valid reports membership.
func (c AcmeCA) Valid() bool { return c == AcmeLetsEncrypt || c == AcmeStaging || c == AcmeZeroSSL }

// OrderPurpose is the purpose of an ACME order an admin asks for: `renew` is the worker's alone.
type OrderPurpose string

// The purposes of an admin's order.
const (
	PurposeIssue OrderPurpose = "issue"
	PurposeTest  OrderPurpose = "test"
)

// ParseOrderPurpose is the one way a text becomes an OrderPurpose; ok is false for anything that is not a member.
func ParseOrderPurpose(s string) (OrderPurpose, bool) {
	p := OrderPurpose(s)
	return p, p.Valid()
}

// Valid reports membership.
func (p OrderPurpose) Valid() bool { return p == PurposeIssue || p == PurposeTest }

// RevokeReason is the reason of a revocation request (RFC 5280 reasons p6-ops 5.5 allows).
type RevokeReason string

// The reasons.
const (
	ReasonKeyCompromise RevokeReason = "key_compromise"
	ReasonSuperseded    RevokeReason = "superseded"
	ReasonCessation     RevokeReason = "cessation"
)

// ParseRevokeReason is the one way a text becomes a RevokeReason; ok is false for anything that is not a member.
func ParseRevokeReason(s string) (RevokeReason, bool) {
	r := RevokeReason(s)
	return r, r.Valid()
}

// Valid reports membership.
func (r RevokeReason) Valid() bool {
	return r == ReasonKeyCompromise || r == ReasonSuperseded || r == ReasonCessation
}

type (
	// AcmeSettingsChange records a change of the ACME settings: the switch before and after, the CA and the two host switches after, and whether
	// EAB values were given. Never the values.
	AcmeSettingsChange struct {
		FromEnabled bool   `json:"from_enabled"`
		ToEnabled   bool   `json:"to_enabled"`
		CA          AcmeCA `json:"ca"`
		AutoPanel   bool   `json:"auto_panel"`
		AutoAdmin   bool   `json:"auto_admin"`
		EABChanged  bool   `json:"eab_changed"`
	}
	// AcmeTermsAccepted records the acceptance of a CA's terms by an admin. The link is not in the row: it is the CA's, stored with the account.
	AcmeTermsAccepted struct {
		CA AcmeCA `json:"ca"`
	}
	// AcmeAccountDeactivate records the request to deactivate an account at its CA.
	AcmeAccountDeactivate struct {
		CA AcmeCA `json:"ca"`
	}
	// AcmeIssue records an order an admin asked for. The names are not in the row: they follow from the kind and the domain settings.
	AcmeIssue struct {
		Order   uuid.UUID    `json:"-"`
		Kind    CertKind     `json:"kind"`
		Purpose OrderPurpose `json:"purpose"`
	}
	// CertificateRevoke records a revocation request: the reason and how many rows it took. The row named is the one the admin chose.
	CertificateRevoke struct {
		Certificate uuid.UUID    `json:"-"`
		Reason      RevokeReason `json:"reason"`
		Rows        int          `json:"rows"`
	}
	// BundleUpload records a file handed to the worker by the page: its size. The hash and the name are not in the row.
	BundleUpload struct {
		Upload    uuid.UUID `json:"-"`
		SizeBytes int64     `json:"size_bytes"`
	}
	// BundleActivate records a request to put a staged or previous version into use.
	BundleActivate struct {
		Bundle  uuid.UUID      `json:"-"`
		Kind    BundleKindName `json:"kind"`
		Version int64          `json:"version"`
	}
	// BundleRollback records a request to go back to the previous version of a kind; Version is the one it goes back to.
	BundleRollback struct {
		Bundle  uuid.UUID      `json:"-"`
		Kind    BundleKindName `json:"kind"`
		Version int64          `json:"version"`
	}
	// NodeBundleFetch records the request that a node fetch a version of a kind.
	NodeBundleFetch struct {
		Node    uuid.UUID      `json:"-"`
		Kind    BundleKindName `json:"kind"`
		Version int64          `json:"version"`
	}
	// UpdateClassChange records a class's switch, or (Fetch) the request to fetch it now, in which case Enabled is the switch as it stands.
	UpdateClassChange struct {
		Class   UpdateClassName `json:"class"`
		Enabled bool            `json:"enabled"`
		Fetch   bool            `json:"fetch"`
	}
)

func (AcmeSettingsChange) Action() string    { return "acme.settings" }
func (AcmeTermsAccepted) Action() string     { return "acme.terms_accepted" }
func (AcmeAccountDeactivate) Action() string { return "acme.account_deactivate" }
func (AcmeIssue) Action() string             { return "acme.issue" }
func (CertificateRevoke) Action() string     { return "certificate.revoke" }
func (BundleUpload) Action() string          { return "bundle.upload" }
func (BundleActivate) Action() string        { return "bundle.activate" }
func (BundleRollback) Action() string        { return "bundle.rollback" }
func (NodeBundleFetch) Action() string       { return "node.bundle_fetch" }
func (UpdateClassChange) Action() string     { return "update.class" }

func (AcmeSettingsChange) Target() string    { return "acme_settings" }
func (AcmeTermsAccepted) Target() string     { return "acme_account" }
func (AcmeAccountDeactivate) Target() string { return "acme_account" }
func (e AcmeIssue) Target() string           { return idTarget("acme_order", e.Order) }
func (e CertificateRevoke) Target() string   { return idTarget("certificate", e.Certificate) }
func (e BundleUpload) Target() string        { return idTarget("bundle_upload", e.Upload) }
func (e BundleActivate) Target() string      { return idTarget("bundle", e.Bundle) }
func (e BundleRollback) Target() string      { return idTarget("bundle", e.Bundle) }
func (e NodeBundleFetch) Target() string     { return idTarget("node", e.Node) }
func (UpdateClassChange) Target() string     { return "update_class" }

func (AcmeSettingsChange) adminEvent()    {}
func (AcmeTermsAccepted) adminEvent()     {}
func (AcmeAccountDeactivate) adminEvent() {}
func (AcmeIssue) adminEvent()             {}
func (CertificateRevoke) adminEvent()     {}
func (BundleUpload) adminEvent()          {}
func (BundleActivate) adminEvent()        {}
func (BundleRollback) adminEvent()        {}
func (NodeBundleFetch) adminEvent()       {}
func (UpdateClassChange) adminEvent()     {}
