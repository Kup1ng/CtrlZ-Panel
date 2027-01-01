package updates

import (
	"strings"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// Class is one of the ten update classes of p6-ops 6.1: the rows of `update_status`, the unit the admin switches, fetches and reads. A closed
// type, so a log line, an alert and a status row can carry it.
type Class string

// The ten classes.
const (
	ClassFilters     Class = "filters"
	ClassServices    Class = "services"
	ClassGeoIP       Class = "geoip"
	ClassDNSRoot     Class = "dnsroot"
	ClassXray        Class = "xray"
	ClassUnbound     Class = "unbound"
	ClassNode        Class = "node"
	ClassPanel       Class = "panel"
	ClassOS          Class = "os"
	ClassCertificate Class = "certificate"
)

// Valid says c is one of the ten.
func (c Class) Valid() bool {
	switch c {
	case ClassFilters, ClassServices, ClassGeoIP, ClassDNSRoot, ClassXray, ClassUnbound, ClassNode, ClassPanel, ClassOS, ClassCertificate:
		return true
	}
	return false
}

// String is the name the status page, the alerts and the logs use.
func (c Class) String() string { return string(c) }

// Spec is a row of the matrix of 6.1, the part the scheduler and the importer decide by.
type Spec struct {
	Class Class
	// Kind is the bundle kind of the class, KIND_UNSPECIFIED for `certificate`, which has none.
	Kind Kind
	// Interval is how often the online source is tried; StaleAfter how long without a success makes the class stale (0 is never, the
	// Xray row).
	Interval, StaleAfter time.Duration
	// Data is true for the kinds that go to activation at once on import (6.2 item 5); the others stay staged and only name the version
	// the node pages offer first.
	Data bool
	// Published is true where the panel signs the active content again under its own key after the import (6.2 item 9, 6.4): geoip and
	// dnsroot. The importer's Publish makes that row active, so the worker must not also activate the imported file's own row.
	Published bool
	// Release is true for the classes whose online source is the release mirror (and, for Xray, a version hint from GitHub).
	Release bool
}

const day = 24 * time.Hour

// matrix is the table of 6.1, read by specOf. It is a function's literal and not a package variable (no package-level mutable state).
func matrix() []Spec {
	return []Spec{
		{Class: ClassFilters, Kind: signv1.Kind_KIND_FILTERS, Interval: day, StaleAfter: 7 * day, Data: true},
		{Class: ClassServices, Kind: signv1.Kind_KIND_SERVICES, Interval: 7 * day, StaleAfter: 60 * day, Data: true},
		{Class: ClassGeoIP, Kind: signv1.Kind_KIND_GEOIP, Interval: 7 * day, StaleAfter: 60 * day, Data: true, Published: true},
		{Class: ClassDNSRoot, Kind: signv1.Kind_KIND_DNSROOT, Interval: 12 * time.Hour, StaleAfter: 5 * day, Data: true, Published: true},
		{Class: ClassXray, Kind: signv1.Kind_KIND_XRAY, Interval: day, Release: true},
		{Class: ClassUnbound, Kind: signv1.Kind_KIND_UNBOUND, Interval: day, StaleAfter: 120 * day, Release: true},
		{Class: ClassNode, Kind: signv1.Kind_KIND_NODE, Interval: day, StaleAfter: 180 * day, Release: true},
		{Class: ClassPanel, Kind: signv1.Kind_KIND_PANEL, Interval: day, StaleAfter: 180 * day, Release: true},
		{Class: ClassOS, Kind: signv1.Kind_KIND_OS_DEBS, Interval: day, StaleAfter: 45 * day, Release: true},
		// The certificate class has no bundle and no scheduler here: the issuer (5.4) owns its row.
		{Class: ClassCertificate},
	}
}

func specOf(c Class) (Spec, bool) {
	for _, s := range matrix() {
		if s.Class == c {
			return s, true
		}
	}
	return Spec{}, false
}

// SpecOf returns the matrix row of a class.
func SpecOf(c Class) (Spec, bool) { return specOf(c) }

// Classes lists the ten classes in the order of 6.1.
func Classes() []Class {
	m := matrix()
	out := make([]Class, len(m))
	for i, s := range m {
		out[i] = s.Class
	}
	return out
}

// ClassOfKind says which class a bundle kind belongs to. The reserved kinds `certs` and `images` belong to none: they are refused on import
// (1.2).
func ClassOfKind(k Kind) (Class, bool) {
	for _, s := range matrix() {
		if s.Kind == k && k != signv1.Kind_KIND_UNSPECIFIED {
			return s.Class, true
		}
	}
	return "", false
}

// KindName is the lower-case name of SC 13 that `bundles.kind` stores and the paths use.
func KindName(k Kind) string {
	return strings.ToLower(strings.TrimPrefix(k.String(), "KIND_"))
}

// KindByName is the inverse of KindName for the eleven kinds, KIND_UNSPECIFIED excluded.
func KindByName(name string) (Kind, bool) {
	for n := range signv1.Kind_name {
		k := signv1.Kind(n)
		if k != signv1.Kind_KIND_UNSPECIFIED && KindName(k) == name {
			return k, true
		}
	}
	return signv1.Kind_KIND_UNSPECIFIED, false
}

// The two values of the `signer` column (p6-ops 3.2 item 3, p6-catalog 13).
const (
	signerOffline = "offline"
	signerPanel   = "panel"
)

// offlineOnly says the kind is installed from a bundle only when catalog_offline signed it (p6-catalog 13). The online catalog_key lives on
// the panel host, so a key stolen there can sign data, and these two kinds hold what decides a Redirect (the never-proxied list and every
// filter table): they come from a source tree and a base that a person reviewed, never from the panel. geoip and dnsroot are the two kinds
// the panel signs itself (p6-ops 4.3), so the panel's key may sign those.
func offlineOnly(k Kind) bool {
	return k == signv1.Kind_KIND_FILTERS || k == signv1.Kind_KIND_SERVICES
}

// refusedOnImport says the kind is one the inbox never takes: `certs` and `images` are reserved and `panel` is installed by the host tool
// from the file itself (6.2 item 2).
func refusedOnImport(k Kind) bool {
	switch k {
	case signv1.Kind_KIND_CERTS, signv1.Kind_KIND_IMAGES, signv1.Kind_KIND_PANEL:
		return true
	}
	return false
}

// backoff is the wait after the n-th failure in a row (n from 1): 15 minutes, 1 hour, 6 hours, then the class's own interval (6.6).
func backoff(n int, interval time.Duration) time.Duration {
	switch {
	case n <= 1:
		return 15 * time.Minute
	case n == 2:
		return time.Hour
	case n == 3:
		return 6 * time.Hour
	}
	return interval
}
