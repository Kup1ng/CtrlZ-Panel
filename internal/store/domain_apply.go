package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

// The apply step's half of domain_settings and certificates (p4-nodes 3.2 item 6, 10.4). It runs as ctrlz_domain_apply,
// the login of the one-shot `ctrlz domain-apply`: SELECT on domain_settings, SELECT on the active rows of kind panel and
// admin and on the active wildcard rows that hold a sealed key, of any source (0186), SELECT on the certificate_id of
// certificate_revocations (0117), and UPDATE of the seven applied_* columns (0187). The one sealed key it can read is
// web_key_ct, which holds the panel and admin keys and nothing else; it holds no grant on wrapped_key_ct. Nothing here is
// tenant data and every method is one transaction of that role; the grants and the policy are the boundary, not these
// statements.

// ErrDomainChanged is DomainApplyCommit's answer when the requested values moved between the read the plan was made from
// and the write: the files of the plan are in place, the columns are not, and a new run decides again.
var ErrDomainChanged = errors.New("store: the domain settings changed during the apply")

// DomainApplyCert is an active panel, admin or wildcard certificate row as the apply step reads it, uploaded or issued. The
// wildcards are read to learn which zones run on a public certificate (the verify origin, p4-nodes 10.3), so their SealedKey is
// always nil: web_key_ct is NULL for every kind but panel and admin, and the role may not read the column the key is in.
type DomainApplyCert struct {
	ID        uuid.UUID
	Kind      string
	ChainPEM  string
	SealedKey []byte // the HPKE seal of the private key (intakeseal.Web); never logged, printed or written as it is
	// Revoked is set for a row named in certificate_revocations, done or not, as in the hub's read (p6-ops 5.5): Choose takes it
	// only when no other row covers the host, so a key reported stolen is not put back while another certificate is there.
	Revoked bool
}

// domainApplyCertsLimit is a ceiling and not a page: a row ends or is retired by hand, so a few rows are active at once.
const domainApplyCertsLimit = 400

// The wildcard filter is the hub's (HubWildcardRows): an active row with a sealed key, of any source, which is what a node is
// served. The "with a sealed key" half is in the policy domain_apply_read and not here, because a WHERE clause needs SELECT on
// the column it names and this role has none on wrapped_key_ct.
const qDomainApplyCerts = `SELECT c.id, c.kind, c.chain_pem, c.web_key_ct,
  EXISTS (SELECT 1 FROM ctrlz.certificate_revocations r WHERE r.certificate_id = c.id)
FROM ctrlz.certificates c
WHERE c.state = 'active' AND c.kind IN ('panel', 'admin', 'wildcard') ORDER BY c.id DESC LIMIT 400`

// DomainApplyLoad reads the settings and the active web certificates in one transaction, so the plan is made from one
// snapshot of both.
func (s *Store) DomainApplyLoad(ctx context.Context) (DomainSettings, []DomainApplyCert, error) {
	var d DomainSettings
	var certs []DomainApplyCert
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		var err error
		if d, err = scanDomain(g.tx.QueryRow(g.ctx, qDomainGet)); err != nil {
			return err
		}
		rows, err := g.tx.Query(g.ctx, qDomainApplyCerts)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var c DomainApplyCert
			if err := rows.Scan(&c.ID, &c.Kind, &c.ChainPEM, &c.SealedKey, &c.Revoked); err != nil {
				return sanitize(err)
			}
			certs = append(certs, c)
		}
		return sanitize(rows.Err())
	})
	return d, certs, err
}

// DomainApplyCommitIn is what the apply step wrote and what it decided from.
type DomainApplyCommitIn struct {
	// Seen is the settings row the plan was made from. Only the five requested columns are compared at the write.
	Seen DomainSettings

	// PanelHost and AdminHost are the hosts that were put in force. Empty records NULL: the host came from the .env or the
	// default, which keeps deciding (R34-r1-9).
	PanelHost, AdminHost string
	// The certificate rows the plan installed, nil for a host that runs on the private CA.
	PanelCert, AdminCert *uuid.UUID
	// ClaimCert is the panel-kind row installed for the claim host, which may differ from PanelCert.
	ClaimCert *uuid.UUID
	// VerifyOrigin is the CTRLZ_VERIFY_ORIGIN the .env holds. Empty records NULL.
	VerifyOrigin string
}

// The applied columns move only while the requested ones are still what the plan read. A row the admin changed in the
// meantime matches nothing, so the answer is ErrDomainChanged and the next run plans again from the new row. The table
// holds one row by construction (a CHECK on its key).
const qDomainApplyCommit = `UPDATE ctrlz.domain_settings SET applied_panel_host = $1, applied_admin_host = $2,
  applied_panel_cert_id = $3, applied_admin_cert_id = $4, applied_claim_cert_id = $5, applied_verify_origin = $6, applied_at = pg_catalog.now()
WHERE dns_zone IS NOT DISTINCT FROM $7 AND panel_host IS NOT DISTINCT FROM $8 AND admin_host IS NOT DISTINCT FROM $9
  AND prev_dns_zone IS NOT DISTINCT FROM $10 AND transition_until IS NOT DISTINCT FROM $11`

// DomainApplyCommit sets the applied_* columns and applied_at.
func (s *Store) DomainApplyCommit(ctx context.Context, in DomainApplyCommitIn) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		tag, err := g.tx.Exec(g.ctx, qDomainApplyCommit, emptyNull(in.PanelHost), emptyNull(in.AdminHost), uuidPtrArg(in.PanelCert), uuidPtrArg(in.AdminCert), uuidPtrArg(in.ClaimCert), emptyNull(in.VerifyOrigin),
			emptyNull(in.Seen.DNSZone), emptyNull(in.Seen.PanelHost), emptyNull(in.Seen.AdminHost), emptyNull(in.Seen.PrevDNSZone), in.Seen.TransitionUntil)
		if err != nil {
			return sanitize(err)
		}
		if tag.RowsAffected() != 1 {
			return ErrDomainChanged
		}
		return nil
	})
}

// uuidPtrArg is NULL for a nil pointer.
func uuidPtrArg(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return *id
}

// DomainApplyCertsCommitIn is what `domain-apply --certs-commit` records: which certificate each web host serves now, with the
// settings the plan was made from (p6-ops 5.6).
type DomainApplyCertsCommitIn struct {
	// Seen is the settings row the plan was made from. The write matches only while the requested columns are still those.
	Seen DomainSettings
	// PanelCert and AdminCert are the rows the plan installed, nil for a host that runs on the private CA.
	PanelCert, AdminCert *uuid.UUID
	// ClaimCert is the row installed for the claim host, nil when it runs on the private CA.
	ClaimCert *uuid.UUID
}

// Only the three certificate columns move: a certificate renewal changes what a host serves and never which host it is, so the
// hosts, `applied_at` and everything the api's Host gate reads stay as the last full apply set them. The match on the
// requested columns is the one of qDomainApplyCommit, so a domain change that landed in between is not overwritten.
const qDomainApplyCertsCommit = `UPDATE ctrlz.domain_settings SET applied_panel_cert_id = $1, applied_admin_cert_id = $2, applied_claim_cert_id = $3
WHERE dns_zone IS NOT DISTINCT FROM $4 AND panel_host IS NOT DISTINCT FROM $5 AND admin_host IS NOT DISTINCT FROM $6
  AND prev_dns_zone IS NOT DISTINCT FROM $7 AND transition_until IS NOT DISTINCT FROM $8`

// DomainApplyCommitCerts sets the three applied certificate ids.
func (s *Store) DomainApplyCommitCerts(ctx context.Context, in DomainApplyCertsCommitIn) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		tag, err := g.tx.Exec(g.ctx, qDomainApplyCertsCommit, uuidPtrArg(in.PanelCert), uuidPtrArg(in.AdminCert), uuidPtrArg(in.ClaimCert),
			emptyNull(in.Seen.DNSZone), emptyNull(in.Seen.PanelHost), emptyNull(in.Seen.AdminHost), emptyNull(in.Seen.PrevDNSZone), in.Seen.TransitionUntil)
		if err != nil {
			return sanitize(err)
		}
		if tag.RowsAffected() != 1 {
			return ErrDomainChanged
		}
		return nil
	})
}
