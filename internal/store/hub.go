package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

// The hub's side of enrolment, node certificates and the private CAs (p4-nodes 3.2 items 3 and 5, 4.2,
// 4.3, 4.4). Every method is one transaction of the role it is called on, and the hub opens the
// store several times over, one pool per kind of work (p4-nodes 5.7): which pool a statement runs on
// is decided by which Store the caller holds, so a method here says nothing about it.
//
// Nothing here is tenant-scoped. The hub's grants on these tables are the whole boundary: hub U on the
// record columns of node_enrollments, hub I and U on node_certs, and a row-level policy that lets it
// write the rows of the two private CAs and no other certificate (migration 0100).

// ErrEnrollRefused is Enroll's one answer for a used, expired, unknown or wrongly bound token: the
// caller cannot tell which, and neither can the sender.
var ErrEnrollRefused = errors.New("store: enrolment token refused")

// ErrNodeGone is returned by HubIssueCert when the node row stopped being active (or changed its key)
// between the read that decided to issue and the write: nothing was written.
var ErrNodeGone = errors.New("store: the node is no longer active")

// HubEnrollIn is the record of a first Enroll: the whole of it is written in one statement, because
// the database freezes it once set (node_enrollments_frozen).
type HubEnrollIn struct {
	TokenHash   []byte
	CSR         []byte
	SPKI        []byte // SHA-256 of the SubjectPublicKeyInfo, 32 bytes
	Hostname    string
	OSRelease   string
	NodeVersion string
	DNSBind     netip.Addr
	DNSAdv      netip.Addr
	ProxyBind   netip.Addr // invalid means none
	ProxyAdv    netip.Addr // invalid means none
	FreeBind    netip.Addr // the FREE_IP pair: both valid or both invalid (SC 5.2b)
	FreeAdv     netip.Addr
	From        netip.Addr
}

const qHubEnroll = `UPDATE ctrlz.node_enrollments SET csr_der = $2, spki_sha256 = $3, key_fingerprint = pg_catalog.encode($3::bytea, 'hex'),
  hostname = $4, os_release = $5, node_version = $6, dns_bind_ip = $7, dns_advertised_ip = $8, proxy_bind_ip = $9,
  proxy_advertised_ip = $10, enrolled_from = $11, free_bind_ip = $12, free_advertised_ip = $13, enrolled_at = pg_catalog.now(), state = 'pending_approval'
WHERE token_hash = $1 AND state = 'issued' AND expires_at > pg_catalog.now() AND bound_ip >>= $11
RETURNING id, key_fingerprint`

// qHubEnrollRefused keeps, on the enrolment whose own live token came from another address, that address: the firewall
// lets a host in only from bound_ip, but a host that shares a set with another node (or reaches the panel over a path it
// does not filter) gets this far, and the admin can then name the address with one click. It matches the token's row
// alone, so a caller with no live token writes nothing, and one row holds one address, the last.
const qHubEnrollRefused = `UPDATE ctrlz.node_enrollments SET refused_from = $2, refused_at = pg_catalog.now()
WHERE token_hash = $1 AND state = 'issued' AND expires_at > pg_catalog.now() AND (bound_ip IS NULL OR NOT bound_ip >>= $2)`

// HubEnroll writes the record of a first Enroll and returns the enrolment id and the fingerprint (the
// hex SHA-256 of the key). A token that is not live, or a source that is not the token's bound address
// (a row without one matches no source), writes no record and is ErrEnrollRefused; for a live token the
// refused source is kept (qHubEnrollRefused).
func (s *Store) HubEnroll(ctx context.Context, in HubEnrollIn) (uuid.UUID, string, error) {
	var id uuid.UUID
	var fp string
	// The refusal is returned after the transaction, not from inside it: an error from inside would roll the refused
	// source back with it.
	refused := false
	err := s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubEnroll, in.TokenHash, in.CSR, in.SPKI, in.Hostname, in.OSRelease, in.NodeVersion,
			addrArg(in.DNSBind), addrArg(in.DNSAdv), addrArg(in.ProxyBind), addrArg(in.ProxyAdv), addrArg(in.From), addrArg(in.FreeBind), addrArg(in.FreeAdv)).Scan(&id, &fp))
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		refused = true
		if !in.From.IsValid() {
			return nil
		}
		_, err = g.tx.Exec(g.ctx, qHubEnrollRefused, in.TokenHash, addrArg(in.From))
		return sanitize(err)
	})
	if err == nil && refused {
		err = ErrEnrollRefused
	}
	return id, fp, err
}

const qHubTokenLive = `SELECT EXISTS (SELECT 1 FROM ctrlz.node_enrollments WHERE token_hash = $1 AND state = 'issued' AND expires_at > pg_catalog.now())`

// HubTokenLive says whether an enrolment token is issued and unexpired: the door of a bundle download
// (p4-nodes 5.1). It runs on the enrollment pool, one connection with a short statement timeout.
func (s *Store) HubTokenLive(ctx context.Context, hash []byte) (bool, error) {
	var live bool
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		return sanitize(g.tx.QueryRow(g.ctx, qHubTokenLive, hash).Scan(&live))
	})
	return live, err
}

// HubEnrollment is what Poll reads: the record, the state, and the node row the admin made when it
// confirmed the fingerprint.
type HubEnrollment struct {
	State      string
	CSR        []byte
	SPKI       []byte // enrolment record's key, SHA-256 of the SPKI
	CertDER    []byte // the certificate a Poll issued, nil before
	NodeID     uuid.UUID
	NodeStatus string // "" when there is no node row yet
	NodeSPKI   []byte
}

const qHubEnrollment = `SELECT e.state, e.csr_der, e.spki_sha256, e.cert_der, e.node_id, n.status, n.spki_sha256
FROM ctrlz.node_enrollments e LEFT JOIN ctrlz.nodes n ON n.id = e.node_id WHERE e.id = $1`

// HubEnrollmentLoad reads one enrolment by id. found is false for an unknown id.
func (s *Store) HubEnrollmentLoad(ctx context.Context, id uuid.UUID) (e HubEnrollment, found bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		var node *uuid.UUID
		var status *string
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubEnrollment, id).Scan(&e.State, &e.CSR, &e.SPKI, &e.CertDER, &node, &status, &e.NodeSPKI))
		if err != nil || !ok {
			return err
		}
		found = true
		if node != nil {
			e.NodeID = *node
		}
		if status != nil {
			e.NodeStatus = *status
		}
		return nil
	})
	return e, found, err
}

const qHubEnrollCert = `UPDATE ctrlz.node_enrollments SET cert_der = $2 WHERE id = $1 AND state = 'approved' AND cert_der IS NULL AND node_id = $3 RETURNING id`
const qHubCertInsert = `INSERT INTO ctrlz.node_certs (serial, node_id, not_before, not_after) VALUES ($1, $2, $3, $4)`
const qHubNodeFirstSerial = `UPDATE ctrlz.nodes SET cert_serial = $2 WHERE id = $1 AND status = 'active' AND spki_sha256 = $3 AND cert_serial IS NULL RETURNING id`

// HubIssueCert records the first certificate of an approved enrolment in one transaction: the
// enrolment's cert_der, the node_certs row and nodes.cert_serial. issued is false when another Poll
// got there first (the caller reads the stored certificate); ErrNodeGone when the node row is no
// longer active with this key, in which case nothing was written. A replayed Poll cannot move
// cert_serial, because the first statement matches only while cert_der is still empty.
func (s *Store) HubIssueCert(ctx context.Context, enrollment, node uuid.UUID, nodeSPKI []byte, serial string, notBefore, notAfter time.Time, certDER []byte) (issued bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		var got uuid.UUID
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubEnrollCert, enrollment, certDER, node).Scan(&got))
		if err != nil || !ok {
			return err
		}
		if _, err := g.tx.Exec(g.ctx, qHubCertInsert, serial, node, notBefore, notAfter); err != nil {
			return sanitize(err)
		}
		ok, err = notFound(g.tx.QueryRow(g.ctx, qHubNodeFirstSerial, node, serial, nodeSPKI).Scan(&got))
		if err != nil {
			return err
		}
		if !ok {
			return ErrNodeGone
		}
		issued = true
		return nil
	})
	return issued, err
}

// HubNode is what a check of a node's certificate reads (p4-nodes 4.4).
type HubNode struct {
	Status         string
	SPKI           []byte
	CertSerial     string
	PrevCertSerial string
}

const qHubNode = `SELECT status, spki_sha256, COALESCE(cert_serial, ''), COALESCE(prev_cert_serial, '') FROM ctrlz.nodes WHERE id = $1`

// HubNodeLoad reads a node row for a certificate check.
func (s *Store) HubNodeLoad(ctx context.Context, id uuid.UUID) (n HubNode, found bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubNode, id).Scan(&n.Status, &n.SPKI, &n.CertSerial, &n.PrevCertSerial))
		found = ok
		return err
	})
	return n, found, err
}

// A renewal. The serial presented is either the current one (it becomes the previous one, so the node
// that never gets the response keeps working) or the previous one (the response was lost: the lost
// serial is dropped and the previous one stays, because the node still holds that certificate).
//
// A row with no serial at all (a restore sets both to NULL, p7-admin-ops 9.7, P4 4.4) renews on the strength of the certificate's key, which
// the check at open tied to the row: the presented serial becomes the previous one, as a current serial would have, so a lost response
// leaves the node its old certificate and its next try is not refused.
const qHubNodeRenew = `UPDATE ctrlz.nodes SET prev_cert_serial = CASE WHEN cert_serial = $4 OR (cert_serial IS NULL AND prev_cert_serial IS NULL) THEN $4 ELSE prev_cert_serial END, cert_serial = $2
WHERE id = $1 AND status = 'active' AND spki_sha256 = $3 AND (cert_serial = $4 OR prev_cert_serial = $4 OR (cert_serial IS NULL AND prev_cert_serial IS NULL)) RETURNING id`

// The first RPC of a node whose serials a restore cleared writes the serial it presented (p7-admin-ops 9.7). Only a row with neither serial,
// and only the key the row holds: the write cannot move a serial that is set, and a second certificate that arrives a moment later finds the
// first one's serial and is judged by it.
const qHubAdoptSerial = `UPDATE ctrlz.nodes SET cert_serial = $2 WHERE id = $1 AND status = 'active' AND spki_sha256 = $3 AND cert_serial IS NULL AND prev_cert_serial IS NULL`

// HubAdoptSerial records the serial of the certificate a node presented, for a row that has none.
func (s *Store) HubAdoptSerial(ctx context.Context, node uuid.UUID, spki []byte, serial string) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		_, err := g.tx.Exec(g.ctx, qHubAdoptSerial, node, serial, spki)
		return sanitize(err)
	})
}

// HubRenewCert writes a renewal: the node_certs row and the node's serials, in one transaction, only
// while the node is active with this key and the presented serial is one of its two. ErrNodeGone
// otherwise, with nothing written.
func (s *Store) HubRenewCert(ctx context.Context, node uuid.UUID, nodeSPKI []byte, presented, serial string, notBefore, notAfter time.Time) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		var got uuid.UUID
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubNodeRenew, node, serial, nodeSPKI, presented).Scan(&got))
		if err != nil {
			return err
		}
		if !ok {
			return ErrNodeGone
		}
		if _, err := g.tx.Exec(g.ctx, qHubCertInsert, serial, node, notBefore, notAfter); err != nil {
			return sanitize(err)
		}
		return nil
	})
}

const qHubClearPrev = `UPDATE ctrlz.nodes SET prev_cert_serial = NULL WHERE id = $1 AND cert_serial = $2 AND prev_cert_serial IS NOT NULL`

// HubClearPrevSerial drops the previous serial once the node has opened an RPC with the new one (4.3).
func (s *Store) HubClearPrevSerial(ctx context.Context, node uuid.UUID, current string) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		_, err := g.tx.Exec(g.ctx, qHubClearPrev, node, current)
		return sanitize(err)
	})
}

const qHubNodeAddrs = `SELECT id, dns_bind_ip, dns_advertised_ip, proxy_bind_ip, proxy_advertised_ip FROM ctrlz.nodes WHERE status <> 'revoked'`

// An approved enrolment counts only while its node is not revoked or removed: a revoked node's host
// must not keep a reserved handshake slot for as long as its enrolment row exists.
const qHubEnrolledFrom = `SELECT e.enrolled_from FROM ctrlz.node_enrollments e
LEFT JOIN ctrlz.nodes n ON n.id = e.node_id
WHERE e.enrolled_from IS NOT NULL AND (e.state = 'pending_approval' OR (e.state = 'approved' AND n.status IS NOT NULL AND n.status <> 'revoked'))`

// HubAddrs is what the 60 s pass learns: the addresses and the non-revoked nodes they belong to.
type HubAddrs struct {
	Addrs []netip.Addr
	Nodes []uuid.UUID // every node that is not revoked
}

// HubNodeAddrs is the set of source addresses that may use the reserved handshake slots (5.1): each
// non-revoked node's bind and advertised addresses, and the address a pending enrolment or an approved
// one of a non-revoked node came from. It is a list of infrastructure addresses of the operator, never
// a client's. Nodes lets the hub forget the last source it saw of a node that is gone.
func (s *Store) HubNodeAddrs(ctx context.Context) (HubAddrs, error) {
	var out HubAddrs
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubNodeAddrs)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var a [4]*netip.Addr
			var id uuid.UUID
			if err := rows.Scan(&id, scanAddr(&a[0]), scanAddr(&a[1]), scanAddr(&a[2]), scanAddr(&a[3])); err != nil {
				return sanitize(err)
			}
			out.Nodes = append(out.Nodes, id)
			for _, p := range a {
				if p != nil {
					out.Addrs = append(out.Addrs, p.Unmap())
				}
			}
		}
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		rows.Close()
		rows2, err := g.tx.Query(g.ctx, qHubEnrolledFrom)
		if err != nil {
			return sanitize(err)
		}
		defer rows2.Close()
		for rows2.Next() {
			var p *netip.Addr
			if err := rows2.Scan(scanAddr(&p)); err != nil {
				return sanitize(err)
			}
			if p != nil {
				out.Addrs = append(out.Addrs, p.Unmap())
			}
		}
		return sanitize(rows2.Err())
	})
	return out, err
}

// ---------------------------------------------------------------------------------------------------
// The private CAs' certificates rows and the live zones (4.3).

// The kinds of certificates row the hub owns.
const (
	CertKindNodeCA = "node_ca"
	CertKindZoneCA = "zone_ca"
)

// HubCertRow is a certificates row of a private CA.
type HubCertRow struct {
	ID        uuid.UUID
	ChainPEM  string
	NotBefore time.Time
	NotAfter  time.Time
	Names     []string
}

const qHubActiveCA = `SELECT id, chain_pem, not_before, not_after, names FROM ctrlz.certificates
WHERE kind = $1 AND state = 'active' AND source = 'issued' ORDER BY not_before DESC, id DESC LIMIT 1`

// HubActiveCA reads the newest active row of a private CA kind.
func (s *Store) HubActiveCA(ctx context.Context, kind string) (r HubCertRow, found bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubActiveCA, kind).Scan(&r.ID, &r.ChainPEM, &r.NotBefore, &r.NotAfter, &r.Names))
		found = ok
		return err
	})
	return r, found, err
}

const qHubRetireCert = `UPDATE ctrlz.certificates SET state = 'retired' WHERE id = $1`
const qHubInsertCA = `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, names, source)
VALUES ($1, $2, $3, $4, 'active', $5, 'issued')`
const qHubDomainChangeJob = `INSERT INTO ctrlz.admin_jobs (kind, params) VALUES ('domain_change', $1::jsonb) ON CONFLICT DO NOTHING`

// HubReplaceCA stores a CA certificate as the active row of its kind and retires the row it replaces
// (old is uuid.Nil when there is none). For the zone CA it also queues the domain_change job whose notice
// carries the reinstall line (4.3): with ON CONFLICT DO NOTHING, since a job in flight reads the state
// when it runs. reinstall is "same_key" or "new_key"; it is a hint in the job row for the operator, since the handler
// (internal/worker/adminjobs, domain_change) reads the live zones and the active zone CA row and never the params.
func (s *Store) HubReplaceCA(ctx context.Context, kind string, old uuid.UUID, chainPEM string, notBefore, notAfter time.Time, names []string, queueJob bool, reinstall string) error {
	params, err := json.Marshal(map[string]string{"reason": "zone_ca_reissued", "reinstall": reinstall})
	if err != nil {
		return err
	}
	if names == nil {
		names = []string{}
	}
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		if old != uuid.Nil {
			if _, err := g.tx.Exec(g.ctx, qHubRetireCert, old); err != nil {
				return sanitize(err)
			}
		}
		if _, err := g.tx.Exec(g.ctx, qHubInsertCA, kind, chainPEM, notBefore, notAfter, names); err != nil {
			return sanitize(err)
		}
		// A replaced node CA is told to the admin in the transaction that replaces it: every node certificate stops chaining
		// to the new one, and an alert written after the commit is lost when the hub dies between the two (I-r1-4). The
		// first row of the kind (old is nil) replaces nothing and tells nothing.
		if kind == CertKindNodeCA && old != uuid.Nil {
			if _, err := g.tx.Exec(g.ctx, qHubAlert, "critical", string(HubAlertNodeCAChanged), "{}"); err != nil {
				return sanitize(err)
			}
		}
		if queueJob {
			if _, err := g.tx.Exec(g.ctx, qHubDomainChangeJob, string(params)); err != nil {
				return sanitize(err)
			}
		}
		return nil
	})
}

// HubZones are the zones domain_settings holds.
type HubZones struct {
	DNSZone         string // "" while no domain is set
	PrevDNSZone     string
	TransitionUntil time.Time // zero when none
}

const qHubZones = `SELECT COALESCE(dns_zone, ''), COALESCE(prev_dns_zone, ''), transition_until FROM ctrlz.domain_settings`

// HubLiveZones reads the zone settings. The live zones are DNSZone and, until TransitionUntil,
// PrevDNSZone (4.3).
func (s *Store) HubLiveZones(ctx context.Context) (z HubZones, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		var until *time.Time
		if err := g.tx.QueryRow(g.ctx, qHubZones).Scan(&z.DNSZone, &z.PrevDNSZone, &until); err != nil {
			return sanitize(err)
		}
		if until != nil {
			z.TransitionUntil = *until
		}
		return nil
	})
	return z, err
}

// ON CONFLICT DO NOTHING needs INSERT alone, which is all the hub holds on alerts. An alert that carries params.key is one row while
// it is open (alerts_open_key_uq), so raising it again for a condition that still holds is a no-op and not an error.
const qHubAlert = `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ($1, $2, $3::jsonb) ON CONFLICT DO NOTHING`

// qHubAlertEvent inserts an event alert already resolved. The hub's INSERT on alerts is table-level, so resolved_at needs no grant of
// its own, and the hub still holds no UPDATE: an event is born closed instead of being closed later by a door that does not exist.
const qHubAlertEvent = `INSERT INTO ctrlz.alerts (severity, kind, params, resolved_at) VALUES ($1, $2, $3::jsonb, pg_catalog.now()) ON CONFLICT DO NOTHING`

// HubAlertIsEvent says whether a kind only informs: no condition ends it and the operator has nothing to do about it, so it is
// written already resolved and the admin list of open alerts keeps meaning "needs action". The admin view still shows it. These are
// the failover decisions of the loop (a membership change, a failback, a hold and its release, a forced failback). A flapping
// warning, a changed or reissued CA and a double quarantine are not events: each asks for a look and stays open until acknowledged.
func HubAlertIsEvent(kind HubAlertKind) bool {
	switch kind {
	case HubAlertFailMembership, HubAlertFailFailback, HubAlertFailHold, HubAlertFailRelease, HubAlertFailForceFailback:
		return true
	}
	return false
}

// HubAlertKind is a closed value: the alert kinds the hub raises.
type HubAlertKind string

// The alerts of the hub's trust code.
const (
	HubAlertZoneCAReissued HubAlertKind = "zone_ca_reissued"
	HubAlertNodeCAChanged  HubAlertKind = "node_ca_changed"
	// HubAlertZoneInvalid says a live zone in domain_settings failed the hub's own zone rule and was left
	// out of the zone CA.
	HubAlertZoneInvalid HubAlertKind = "zone_invalid"
	// HubAlertNodeClockSkew says a node's clock differs from the hub's by more than 2 s (p4-nodes 5.3).
	HubAlertNodeClockSkew HubAlertKind = "node_clock_skew"
	// HubAlertNodeOutdatedFree says free DNS is on and a node reports a version below the first one that serves it on its own address
	// (SC 5.2b, Version re-check); the hub has told the node FreeDnsOff.
	HubAlertNodeOutdatedFree HubAlertKind = "node_outdated_free"
	// HubAlertNodeAddressRole says the role probe found the roles of a node's addresses crossed (SC 5.2b, Role check): the node is held, and the
	// provider's mapping of its public addresses to the bind addresses has to be fixed. It ends when two rounds match.
	HubAlertNodeAddressRole HubAlertKind = "node_address_role"
	// HubAlertQuarantineTwoNodes says two nodes quarantined the same item for the same reason (p4-nodes 5.3, SC 9.7).
	HubAlertQuarantineTwoNodes HubAlertKind = "node_quarantine_two_nodes"
	// HubAlertRevocationPending says a node is 60 s behind a Revocation (5.5, R34).
	HubAlertRevocationPending HubAlertKind = "node_revocation_pending"
	// The alerts of the failover loop (8a.4 Admin, 8a.6): every signing event but a refresh names its row, and the hub alerts for a
	// node that has resolve paths and none healthy, which moves nothing by itself.
	HubAlertFailMembership        HubAlertKind = "failover_membership"
	HubAlertFailWithdrawal        HubAlertKind = "failover_withdrawal"
	HubAlertFailWithdrawalResolve HubAlertKind = "failover_withdrawal_resolve"
	HubAlertFailFailback          HubAlertKind = "failover_failback"
	HubAlertFailHold              HubAlertKind = "failover_hold"
	HubAlertFailRelease           HubAlertKind = "failover_release"
	HubAlertFailForceFailback     HubAlertKind = "failover_force_failback"
	HubAlertFailFlapping          HubAlertKind = "failover_flapping"
	HubAlertFailNotDecided        HubAlertKind = "failover_event_not_committed"
	HubAlertNodeCannotResolve     HubAlertKind = "node_cannot_resolve"
	// HubAlertWildcardUnusable says the uploaded wildcard chosen for a zone cannot be served: its key does not open with the
	// hub's intake key, is not a key, or is not the leaf's. No node gets that zone's certificate while it lasts.
	HubAlertWildcardUnusable HubAlertKind = "wildcard_unusable"
	// HubAlertCertRowRefused says an active wildcard row is no certificate the hub will serve: its chain does not parse, or does not verify to a
	// public root (p6-ops 5.5). Keyed by the certificate id; only an admin's ack ends it, because nothing the hub sees says the row was fixed.
	HubAlertCertRowRefused HubAlertKind = "cert_row_refused"
	// HubAlertNTSLeafWritten says the hub wrote a new NTS leaf for the panel host's chrony (7.10): chrony reads it only at start, so
	// the operator restarts it.
	HubAlertNTSLeafWritten HubAlertKind = "nts_leaf_written"
	// HubAlertNodeStreamLost says an active node has sent no Heartbeat for more than 90 s: its Control stream is gone (p4-nodes 7.3).
	// The proto has no alert message, so this is the only way the panel learns of it.
	HubAlertNodeStreamLost HubAlertKind = "node_stream_lost"

	// The alert kinds of p4b-proxy 11. Each is keyed by the node's id, raised by the hub when the condition appears and closed by
	// ctrlz_fn.node_alert_close when it is gone. The first five are the values of Heartbeat.faults by their names.
	HubAlertNFTFailed       HubAlertKind = "nft_failed"
	HubAlertXrayDown        HubAlertKind = "xray_down"
	HubAlertBlockKeyMissing HubAlertKind = "block_key_missing"
	HubAlertGrantsFull      HubAlertKind = "grants_full"
	HubAlertXrayStuck       HubAlertKind = "xray_stuck"
	// HubAlertLocationDown says a location of a node has had no healthy config for 10 minutes (6.4).
	HubAlertLocationDown HubAlertKind = "location_down"
	// HubAlertXrayUpgradeBlocked says the node's upgrade of Xray was tried and did not take (7.7).
	HubAlertXrayUpgradeBlocked HubAlertKind = "xray_upgrade_blocked"
	// HubAlertProxyUnreachable says PROXY_IP of a node does not answer on 443 from the hub or from the nodes that can judge (9.2).
	HubAlertProxyUnreachable HubAlertKind = "proxy_unreachable"

	// The four alert kinds of p6-ops 6.6 that a node's Heartbeat.faults decides (7.4), keyed by the node's id and closed by the same
	// ctrlz_fn.node_alert_close (migration 0117 gives it twelve kinds): the root chain a node refused (4.2), the local root zone it refused
	// (8.3), a root zone that went stale while the node is cut off (8.3) and a host filter that touches the node's addresses (7.5).
	HubAlertRootRefused       HubAlertKind = "root_refused"
	HubAlertRootZoneRefused   HubAlertKind = "root_zone_refused"
	HubAlertRootStaleIsolated HubAlertKind = "root_stale_isolated"
	HubAlertHostFilter        HubAlertKind = "host_filter"

	// HubAlertCatalogNodeLag says an active node's Heartbeat.catalog_version has differed from the released catalogue version for 30 minutes (p6-catalog 11.2, 6.6).
	// Keyed by the node's id and closed by the same ctrlz_fn.node_alert_close (migration 0121 gives it thirteen kinds).
	HubAlertCatalogNodeLag HubAlertKind = "catalog_node_lag"

	// HubAlertNodeAheadOfLog says a node's Heartbeat.applied_seq is above the head of the panel's log (p7-admin-ops 9.8). It follows a restore whose
	// head floor missed what a node holds; the node is never fed backwards. Critical, keyed by the node's id, closed by node_alert_close (migration 0175).
	HubAlertNodeAheadOfLog HubAlertKind = "node_ahead_of_log"
	// HubAlertEndpointDNSCut says a node cannot read the policy of an Endpoint and answers SERVFAIL for it (p4-nodes 7.6a, Plan.md D167 item 2).
	// Critical, keyed by the node's and the Endpoint's ids, raised by HubCutReport and ended by HubCutAlertsClose (hubcut.go), through
	// ctrlz_fn.hub_cut_alerts_close (migration 0201).
	HubAlertEndpointDNSCut HubAlertKind = "endpoint_dns_cut"
	// HubAlertEndpointDNSCutMany says a node has cut more Endpoints than CutAlertsPerNode alerts name. Critical, keyed by the node's id,
	// raised and ended as the one above.
	HubAlertEndpointDNSCutMany HubAlertKind = "endpoint_dns_cut_many"
	// HubAlertLogViewStuck says the hub met a config log it cannot follow, such as one that went back after a restore that did not
	// restart it, so no node gets anything newer from it (p4-nodes 5.5 item 8, which says why restarting the hub is not the way
	// out). It is about the hub (key "hub") and ends by an admin's acknowledgement, not by hub_alert_close.
	HubAlertLogViewStuck HubAlertKind = "log_view_stuck"
)

// HubAlertIsNodeKind says whether a kind is one of P4b's, which ctrlz_fn.node_alert_close ends (it closes these kinds and no other,
// and takes the node's id as the key). The older kinds end through hub_alert_close.
func HubAlertIsNodeKind(kind HubAlertKind) bool {
	switch kind {
	case HubAlertNFTFailed, HubAlertXrayDown, HubAlertBlockKeyMissing, HubAlertGrantsFull, HubAlertXrayStuck, HubAlertLocationDown,
		HubAlertXrayUpgradeBlocked, HubAlertProxyUnreachable,
		HubAlertRootRefused, HubAlertRootZoneRefused, HubAlertRootStaleIsolated, HubAlertHostFilter, HubAlertCatalogNodeLag, HubAlertNodeAheadOfLog:
		return true
	}
	return false
}

// HubNodeAlertCloser is what ends an alert of one of those kinds. *Store has it.
type HubNodeAlertCloser interface {
	HubAlertClose(ctx context.Context, kind string, node uuid.UUID) (closed int, err error)
}

// HubConfigStateWriter is what writes Heartbeat.xray_configs on the telemetry pool. *Store has it.
type HubConfigStateWriter interface {
	HubConfigStates(ctx context.Context, node uuid.UUID, in []ConfigState) (written int, err error)
}

// HubAlert inserts an alert. params carry names and counts only, never a key or a token.
func (s *Store) HubAlert(ctx context.Context, severity string, kind HubAlertKind, params map[string]string) error {
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		// Two literal Exec calls and not a chosen variable: the SQL lint accepts only a constant at the call.
		if HubAlertIsEvent(kind) {
			_, err := g.tx.Exec(g.ctx, qHubAlertEvent, severity, string(kind), string(b))
			return sanitize(err)
		}
		_, err := g.tx.Exec(g.ctx, qHubAlert, severity, string(kind), string(b))
		return sanitize(err)
	})
}

const qHubAlertResolve = `SELECT ctrlz_fn.hub_alert_close($1::text, $2::text)`

// HubAlertResolver is what a component needs to end an alert whose condition is over. *Store has it, and a component that is given a
// smaller Alerter finds it by a type assertion, so a test double that only raises keeps compiling.
type HubAlertResolver interface {
	HubAlertResolve(ctx context.Context, kind HubAlertKind, key string) (int, error)
}

// HubAlertResolve sets resolved_at of the open alert of a kind and a key (params.key: a node's id, or a fixed word for an alert
// about the hub itself) and says how many rows it closed, which is one or none. It is the one door migration 0106 gives: the hub
// holds INSERT only on alerts, and the function closes the kinds the hub raises and no other.
func (s *Store) HubAlertResolve(ctx context.Context, kind HubAlertKind, key string) (closed int, err error) {
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		var n int32
		if err := g.tx.QueryRow(g.ctx, qHubAlertResolve, string(kind), key).Scan(&n); err != nil {
			return sanitize(err)
		}
		closed = int(n)
		return nil
	})
	return closed, err
}

// HubWildcardRow is a wildcard certificate row, uploaded or issued, as the hub reads it: the chain and the key sealed to the hub's own
// intake key (intakeseal.Wildcard), which the hub alone can open (p4-nodes 3.3, 4.3; p6-ops 5.5).
type HubWildcardRow struct {
	ID        uuid.UUID
	ChainPEM  string
	SealedKey []byte // never logged, printed or sent as it is: the hub opens it and seals the key again for one node
	// Revoked says the row is named in certificate_revocations (p6-ops 5.4): certcheck.Choose picks such a row only when no other is.
	Revoked bool
}

// The limit of 400 is a ceiling and not a page: an uploaded certificate ends or is retired by hand, so a few rows are
// active at once.
const qHubWildcards = `SELECT c.id, c.chain_pem, c.wrapped_key_ct,
  EXISTS (SELECT 1 FROM ctrlz.certificate_revocations r WHERE r.certificate_id = c.id)
FROM ctrlz.certificates c
WHERE c.kind = 'wildcard' AND c.state = 'active' AND c.wrapped_key_ct IS NOT NULL ORDER BY c.id DESC LIMIT 400`

// HubWildcardRows reads the active wildcard rows of any source, each with whether certificate_revocations names it (p6-ops 5.5: Choose
// takes the row that ends last whatever its source, and a revoked one only when no other is). The row-level policy hub_read already lets
// the hub see this kind (it reads the zone CA rows through the same table), and migration 0117 gives it SELECT on the one column of
// certificate_revocations; the choice among the rows is certcheck.Choose's, made by the caller.
func (s *Store) HubWildcardRows(ctx context.Context) ([]HubWildcardRow, error) {
	var out []HubWildcardRow
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubWildcards)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r HubWildcardRow
			if err := rows.Scan(&r.ID, &r.ChainPEM, &r.SealedKey, &r.Revoked); err != nil {
				return sanitize(err)
			}
			out = append(out, r)
		}
		return sanitize(rows.Err())
	})
	return out, err
}
