package store

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// AppleTrust is how a device trusts the nodes' certificate for the zone now, as the Apple profile needs to know it (P3 7.3). It is the hub's own choice
// seen from the tenant side: the hub serves a zone with the uploaded or issued wildcard that certcheck.Choose picks, and with its private zone
// CA when none is (p4-nodes 4.3). The API asks the same question of the same rows, so a profile carries a root exactly when the nodes need one.
type AppleTrust struct {
	// Zone is dns_zone, empty while no domain is set.
	Zone string
	// Public is true when an active wildcard covers the zone: devices trust it through their own roots and a profile embeds nothing.
	Public bool
	// RootDER is the active zone CA certificate (the newest by its insert time, the one the staleness clause compares with) in private mode. It is
	// nil in public mode, and nil in private mode while the hub has issued no zone CA, which is a zone no profile can serve yet.
	RootDER []byte
}

// AppleRootFingerprint names a root for apple_profile_root: the lowercase hex SHA-256 of its DER. It is the one function the download (which writes
// the record) and the staleness check (which compares with it) both use, so the two cannot name one root two ways. The empty string is not a
// fingerprint: it is the record of a profile that embeds no root.
func AppleRootFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ErrAppleTrustRow is a zone CA row the tenant cannot use as read: its text is not a chain of certificates, or its names do not list the zone, so
// the root is the CA of another zone (PT-r2-1, PT-r2-3). It carries no row content.
var ErrAppleTrustRow = errors.New("store: the zone CA row is not a usable root for the zone")

// qAppleWildcards is the hub's own filter (qHubWildcards) minus the two columns the tenant may not read: the sealed key and the revocations. The
// first would only drop a row the hub cannot serve, and a row is revoked or not does not change whether a wildcard covers the zone (Choose picks a
// revoked row when it is the only one), so neither changes the mode. LIMIT is the hub's.
const qAppleWildcards = `SELECT chain_pem FROM ctrlz.certificates WHERE kind = 'wildcard' AND state = 'active' ORDER BY not_before DESC LIMIT 400`

const qAppleZoneCA = `SELECT chain_pem, names FROM ctrlz.certificates WHERE kind = 'zone_ca' AND state = 'active' ORDER BY created_at DESC, not_before DESC LIMIT 1`

// AppleTrust reads the zone, the active wildcard rows and the active zone CA, and says which mode the zone is in at now. Both tables are global
// and read as ctrlz_tenant, whose policies show the zone CA rows and the active wildcard rows only (migration 0131).
func (t Tx) AppleTrust(now time.Time) (AppleTrust, error) {
	var out AppleTrust
	zone, err := t.DNSZone()
	if err != nil {
		return out, err
	}
	out.Zone = zone
	if zone != "" {
		rows, err := t.tx.Query(t.ctx, qAppleWildcards)
		if err != nil {
			return out, sanitize(err)
		}
		chains, err := collectStrings(rows)
		if err != nil {
			return out, err
		}
		if t.apple.public(zone, chains, now) {
			out.Public = true
			return out, nil
		}
	}
	var chain string
	var names []string
	ok, err := notFound(t.tx.QueryRow(t.ctx, qAppleZoneCA).Scan(&chain, &names))
	if err != nil || !ok {
		return out, err
	}
	// ParseChain refuses any block that is not a certificate, so a key that landed in the row is an error here and never reaches a profile.
	certs, err := certcheck.ParseChain([]byte(chain))
	if err != nil {
		return out, ErrAppleTrustRow
	}
	// The hub signs the zone CA name-constrained to the live zones and writes the same zones into names, but it reissues only on its next pass
	// after a domain change, and never for a zone it refuses (domain_invalid). Until then the newest active row is the CA of another zone, which
	// no leaf of this zone chains to: a profile that embeds it installs and then fails every lookup, so it is no root at all (a 409 for the
	// download, a stale mark for the profiles that hold an older root). With no zone set there is nothing to compare.
	if zone != "" && !slices.Contains(names, zone) {
		return out, ErrAppleTrustRow
	}
	out.RootDER = certs[0].Raw
	return out, nil
}

// WithAppleRoots replaces the public roots a wildcard must verify to in AppleTrust. Only tests call it, with a root of their own; the default is
// the embedded Mozilla roots, as for the hub.
func (s *Store) WithAppleRoots(p *x509.CertPool) *Store {
	s.apple.setRoots(p)
	return s
}

// appleModeTTL is how long the answer of the wildcard choice is reused while the rows it was made from are the same. The choice only changes with
// the rows, or when a certificate's validity ends, and a few seconds of lateness at that boundary cost nothing, where the choice itself (a chain
// check of every active wildcard) is too heavy for every Endpoint read (PT-r1-1). The hub keeps its own choice the same way (wildcardTTL).
const appleModeTTL = 10 * time.Second

// appleState is what the Store keeps for AppleTrust: the public roots, built once (certcheck.EmbeddedRoots parses the whole Mozilla bundle, and
// its own comment tells a caller that judges many rows to build it once), and the last wildcard choice. The zero value is ready. It holds no
// tenant data: the key is a hash of the zone and of the chains, which are public.
type appleState struct {
	mu       sync.Mutex
	roots    *x509.CertPool // a test's own roots; nil means the embedded ones
	embedded *x509.CertPool // built on the first choice that has a wildcard to check
	memo     struct {
		key    [sha256.Size]byte
		at     time.Time
		public bool
		set    bool
	}
}

func (a *appleState) setRoots(p *x509.CertPool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.roots, a.memo.set = p, false
}

func (a *appleState) pool() *x509.CertPool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.roots != nil {
		return a.roots
	}
	if a.embedded == nil {
		a.embedded = certcheck.EmbeddedRoots()
	}
	return a.embedded
}

// public says whether certcheck.Choose finds a wildcard that covers the zone among the chains. No chain is no wildcard, and then the root pool is
// not even built.
func (a *appleState) public(zone string, chains []string, now time.Time) bool {
	if len(chains) == 0 {
		return false
	}
	h := sha256.New()
	for _, c := range append([]string{zone}, chains...) {
		// The length goes first, so two lists that join to the same text are two keys.
		var n [8]byte
		for i, v := 0, len(c); i < 8; i, v = i+1, v>>8 {
			n[i] = byte(v)
		}
		h.Write(n[:])
		h.Write([]byte(c))
	}
	var key [sha256.Size]byte
	h.Sum(key[:0])
	a.mu.Lock()
	if m := &a.memo; m.set && m.key == key && !now.Before(m.at) && now.Sub(m.at) < appleModeTTL {
		pub := m.public
		a.mu.Unlock()
		return pub
	}
	a.mu.Unlock()

	in := make([]certcheck.Row, len(chains))
	for i, c := range chains {
		// The id only breaks a tie between two rows that end together, and no tie changes whether one covers the zone.
		in[i] = certcheck.Row{ID: uuid.UUID{}, State: "active", ChainPEM: c}
	}
	_, _, pub := certcheck.Choose(in, certcheck.Wildcard, certcheck.Scope{Zones: []string{zone}}, now, certcheck.Options{Roots: a.pool()})

	a.mu.Lock()
	a.memo.key, a.memo.at, a.memo.public, a.memo.set = key, now, pub, true
	a.mu.Unlock()
	return pub
}

// settleRootStale finishes apple_profile_stale for rows read by the Endpoint selects. The statement gives it two facts of the profile: whether the
// active zone CA row is newer than the profile (appleRootNewer, the clause of T-248) and the root the profile embeds (appleRoot, D106). What either
// means depends on how the zone is served now, which only the Go side can say (it takes the chain checks of certcheck). Stale means the devices that
// hold the profile fail, or may fail, against what the nodes serve now, so a zone that is public now marks no profile (the wildcard chains to
// roots the device already has, and a root a profile holds beyond that does no harm), and a zone that is private now marks:
//   - a profile older than the active zone CA row (the original clause, which also judges a record that is NULL, a profile of before migration 0135);
//   - a profile whose record is the empty string or the fingerprint of another root: it was made while a wildcard covered the zone and embeds
//     nothing, or it holds a root the zone has since replaced, and in both cases the private-CA leaf the nodes serve chains to no root the device
//     trusts (PT-r1-7). This catches what the first clause cannot, because the zone CA row almost always predates a profile made under a wildcard.
//
// A NULL record adds no reason: nothing says what that profile embeds. A zone CA row that is no usable root (broken) names no root any record
// could equal, so every profile with a record is stale. The read happens only when some row needs it, so a listing with no downloaded profile
// costs nothing extra.
func (t Tx) settleRootStale(rows []EndpointRow) error {
	need := false
	for i := range rows {
		if (rows[i].appleRootNewer || rows[i].appleRoot != nil) && !rows[i].AppleStale {
			need = true
		}
	}
	if !need {
		return nil
	}
	tr, err := t.AppleTrust(appclock.Now())
	// A zone CA row that holds no certificate is a private zone with a broken root: the profile is stale, and no read of an Endpoint may fail
	// for it (the download refuses to build with it, which is where it is told).
	broken := errors.Is(err, ErrAppleTrustRow)
	if err != nil && !broken {
		return err
	}
	private := broken || (!tr.Public && tr.RootDER != nil)
	if !private {
		return nil
	}
	var current string
	if !broken {
		current = AppleRootFingerprint(tr.RootDER)
	}
	for i := range rows {
		r := &rows[i]
		if r.appleRootNewer || (r.appleRoot != nil && (broken || *r.appleRoot != current)) {
			r.AppleStale = true
		}
	}
	return nil
}
