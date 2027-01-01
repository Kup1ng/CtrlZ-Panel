package store

import "github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"

// ZoneCARoot is the public half of the private zone CA as the tenant side may read it (p6-ops 9.9, p3 7.3): the certificate and the zones the hub
// signed it for. It has no key field on purpose. ctrlz_tenant holds no grant on wrapped_key_ct, and its policy tenant_zone_ca shows zone_ca rows
// only (migrations 0100, 0117), so no new grant was needed for the second reader of this row.
type ZoneCARoot struct {
	// RootDER is the certificate.
	RootDER []byte
	// Zones are the names the hub wrote beside it: the live zone and, during a domain transition, the previous one (p3-endpoints 3.2 item 5).
	Zones []string
}

// The newest row by insert time, the one the Apple staleness clause compares with (endpointColumns).
const qTenantZoneCA = `SELECT chain_pem, names FROM ctrlz.certificates WHERE kind = 'zone_ca' AND state = 'active' ORDER BY created_at DESC, not_before DESC LIMIT 1`

// ZoneCA reads the active zone CA. ok is false while the hub has issued none. A row whose text is not a chain of certificates is
// ErrAppleTrustRow, so a caller can treat it as "no usable root" rather than fail its whole page. The zones are not judged here: whether they
// cover the current zone is the caller's question.
func (t Tx) ZoneCA() (ZoneCARoot, bool, error) {
	var chain string
	var names []string
	ok, err := notFound(t.tx.QueryRow(t.ctx, qTenantZoneCA).Scan(&chain, &names))
	if err != nil || !ok {
		return ZoneCARoot{}, false, err
	}
	// ParseChain refuses any block that is not a certificate, so a key that landed in the row is an error here and never reaches a caller.
	certs, err := certcheck.ParseChain([]byte(chain))
	if err != nil {
		return ZoneCARoot{}, false, ErrAppleTrustRow
	}
	return ZoneCARoot{RootDER: certs[0].Raw, Zones: names}, true, nil
}
