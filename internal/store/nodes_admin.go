package store

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The admin's half of the node tables (p4-nodes 4.2 steps 1 to 5, 9.2): enrolment records, the nodes
// list and the reports of a node. Every method runs in WithGlobal as ctrlz_admin, so its reach is the
// role's grants and nothing more (migrations 0100 and 0200: the admin inserts a node row without status or
// failover columns, and writes an enrolment through three columns of INSERT and six of UPDATE). A node
// is never tenant data, so nothing here is scoped to a tenant.

// NodeEnrollment is one row of node_enrollments as the admin page shows it (4.2 step 4). It carries no
// token hash, no CSR and no certificate: the admin compares the fingerprint and the addresses with the host's
// console and needs nothing else of the record.
type NodeEnrollment struct {
	ID           uuid.UUID
	State        string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	BoundIP      *netip.Addr
	NodeID       *uuid.UUID
	Fingerprint  string // hex SHA-256 of the key, empty before the first Enroll
	DNSBind      *netip.Addr
	DNSAdv       *netip.Addr
	ProxyBind    *netip.Addr
	ProxyAdv     *netip.Addr
	FreeBind     *netip.Addr // the FREE_IP pair the node sent (SC 5.2b), both nil when it has none
	FreeAdv      *netip.Addr
	Hostname     string
	OSRelease    string
	NodeVersion  string
	EnrolledAt   *time.Time
	EnrolledFrom *netip.Addr
	ApprovedAt   *time.Time
	RejectedAt   *time.Time
	// RefusedFrom is the last address the hub refused while it held this record's own token (p4-nodes 4.2a), nil for none.
	RefusedFrom *netip.Addr
	RefusedAt   *time.Time
}

const enrollmentColumns = `id, state, created_at, expires_at, bound_ip, node_id, COALESCE(key_fingerprint, ''),
  dns_bind_ip, dns_advertised_ip, proxy_bind_ip, proxy_advertised_ip, free_bind_ip, free_advertised_ip,
  COALESCE(hostname, ''), COALESCE(os_release, ''), COALESCE(node_version, ''),
  enrolled_at, enrolled_from, approved_at, rejected_at, refused_from, refused_at`

func scanEnrollment(row pgx.Row) (NodeEnrollment, error) {
	var e NodeEnrollment
	err := row.Scan(&e.ID, &e.State, &e.CreatedAt, &e.ExpiresAt, scanAddr(&e.BoundIP), &e.NodeID, &e.Fingerprint,
		scanAddr(&e.DNSBind), scanAddr(&e.DNSAdv), scanAddr(&e.ProxyBind), scanAddr(&e.ProxyAdv), scanAddr(&e.FreeBind), scanAddr(&e.FreeAdv),
		&e.Hostname, &e.OSRelease, &e.NodeVersion,
		&e.EnrolledAt, scanAddr(&e.EnrolledFrom), &e.ApprovedAt, &e.RejectedAt, scanAddr(&e.RefusedFrom), &e.RefusedAt)
	return e, err
}

const qNodeEnrollmentCreate = `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip)
VALUES ($1, now() + make_interval(secs => $2), $3) RETURNING id, expires_at`

// NodeEnrollmentCreate stores the hash of a new token with its expiry, which the database adds to its own
// clock (the hub compares expires_at with now() as well, so both sides use one clock), and returns the id
// and the expiry it computed. bound is the one address the token may be used from and 9443 opens for.
func (g GlobalTx) NodeEnrollmentCreate(tokenHash []byte, ttl time.Duration, bound netip.Addr) (uuid.UUID, time.Time, error) {
	var id uuid.UUID
	var exp time.Time
	err := g.tx.QueryRow(g.ctx, qNodeEnrollmentCreate, tokenHash, ttl.Seconds(), addrArg(bound)).Scan(&id, &exp)
	return id, exp, sanitize(err)
}

const qNodeEnrollmentsPage = `SELECT ` + enrollmentColumns + ` FROM ctrlz.node_enrollments
WHERE ($1::uuid IS NULL OR id < $1) ORDER BY id DESC LIMIT $2`

// NodeEnrollmentsPage lists enrolment records newest first. before is the last id of the previous page
// (the nil uuid for the first).
func (g GlobalTx) NodeEnrollmentsPage(before uuid.UUID, limit int) ([]NodeEnrollment, error) {
	rows, err := g.tx.Query(g.ctx, qNodeEnrollmentsPage, nilUUID(before), int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []NodeEnrollment
	for rows.Next() {
		e, err := scanEnrollment(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, e)
	}
	return out, sanitize(rows.Err())
}

const qNodeEnrollmentLock = `SELECT ` + enrollmentColumns + `, spki_sha256 FROM ctrlz.node_enrollments WHERE id = $1` + lockUpdate

// NodeEnrollmentLock reads one record and locks its row, so two admins confirming or rejecting it at once
// are ordered. spki is the SHA-256 of the enrolled key (nil before the first Enroll).
func (g GlobalTx) NodeEnrollmentLock(id uuid.UUID) (e NodeEnrollment, spki []byte, found bool, err error) {
	row := g.tx.QueryRow(g.ctx, qNodeEnrollmentLock, id)
	var e2 NodeEnrollment
	err = row.Scan(&e2.ID, &e2.State, &e2.CreatedAt, &e2.ExpiresAt, scanAddr(&e2.BoundIP), &e2.NodeID, &e2.Fingerprint,
		scanAddr(&e2.DNSBind), scanAddr(&e2.DNSAdv), scanAddr(&e2.ProxyBind), scanAddr(&e2.ProxyAdv), scanAddr(&e2.FreeBind), scanAddr(&e2.FreeAdv),
		&e2.Hostname, &e2.OSRelease, &e2.NodeVersion,
		&e2.EnrolledAt, scanAddr(&e2.EnrolledFrom), &e2.ApprovedAt, &e2.RejectedAt, scanAddr(&e2.RefusedFrom), &e2.RefusedAt, &spki)
	found, err = notFound(err)
	return e2, spki, found, err
}

const qNodeEnrollmentReject = `UPDATE ctrlz.node_enrollments SET state = 'rejected', rejected_at = now() WHERE id = $1`

// NodeEnrollmentReject moves a locked record to rejected (an issued token withdrawn, or a pending record
// the admin did not recognise). The database refuses any other move of state.
func (g GlobalTx) NodeEnrollmentReject(id uuid.UUID) error {
	_, err := g.tx.Exec(g.ctx, qNodeEnrollmentReject, id)
	return sanitize(err)
}

// The guard on state and expiry is here and not only in the route: an expired row stays 'issued' until the worker moves
// it, and it must not get an address after its token is dead.
const qNodeEnrollmentSource = `UPDATE ctrlz.node_enrollments SET bound_ip = $2 WHERE id = $1 AND state = 'issued' AND expires_at > pg_catalog.now()`

// NodeEnrollmentSource changes the one address of an issued, unexpired record; its token and expiry stay. ok is false for
// any other record.
func (g GlobalTx) NodeEnrollmentSource(id uuid.UUID, bound netip.Addr) (ok bool, err error) {
	tag, err := g.tx.Exec(g.ctx, qNodeEnrollmentSource, id, addrArg(bound))
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() == 1, nil
}

const qNodeEnrollmentApprove = `UPDATE ctrlz.node_enrollments SET state = 'approved', node_id = $2, approved_by = $3, approved_at = now() WHERE id = $1`

// NodeEnrollmentApprove moves a locked pending_approval record to approved and names its node row. The
// trigger node_enrollments_frozen refuses an approved record without a node.
func (g GlobalTx) NodeEnrollmentApprove(id, node, admin uuid.UUID) error {
	_, err := g.tx.Exec(g.ctx, qNodeEnrollmentApprove, id, node, nilUUID(admin))
	return sanitize(err)
}

const qNodeKeyKnown = `SELECT EXISTS (SELECT 1 FROM ctrlz.nodes WHERE spki_sha256 = $1)
  OR EXISTS (SELECT 1 FROM ctrlz.node_spki_retired WHERE spki_sha256 = $1)`

// NodeKeyKnown says whether a key was ever admitted: it is in nodes (any status) or in node_spki_retired
// (a revoked or removed node's key, kept by a trigger so that a key once admitted is never admitted
// again, 4.2 step 4).
func (g GlobalTx) NodeKeyKnown(spki []byte) (bool, error) {
	var known bool
	err := g.tx.QueryRow(g.ctx, qNodeKeyKnown, spki).Scan(&known)
	return known, sanitize(err)
}

const qNodeSlotsTaken = `SELECT slot FROM ctrlz.nodes ORDER BY slot`

// NodeSlotsTaken lists the slots in use. A revoked node keeps its slot until its row is removed.
func (g GlobalTx) NodeSlotsTaken() ([]int, error) {
	rows, err := g.tx.Query(g.ctx, qNodeSlotsTaken)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var s int16
		if err := rows.Scan(&s); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, int(s))
	}
	return out, sanitize(rows.Err())
}

// NewNode is the insert of a confirmed node: it always starts pending (the admin's INSERT grant has no
// status column) and carries the key of its enrolment record.
type NewNode struct {
	Slot      int
	Name      string
	DNSBind   netip.Addr
	DNSAdv    netip.Addr
	ProxyBind netip.Addr // invalid means none
	ProxyAdv  netip.Addr // invalid means none
	FreeBind  netip.Addr // invalid means none; both free addresses are set or neither
	FreeAdv   netip.Addr
	SPKI      []byte
	// PanelSource is the address the node dialled the panel from, private or the public one the admin wrote, invalid for
	// none (hostfw.PanelSource).
	PanelSource netip.Addr
}

const qNodeInsert = `INSERT INTO ctrlz.nodes (slot, name, dns_bind_ip, dns_advertised_ip, proxy_bind_ip, proxy_advertised_ip, spki_sha256, free_bind_ip, free_advertised_ip,
  panel_source_ip)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`

// NodeInsert inserts the pending row of a confirmed enrolment. A slot or a key taken by a racing
// transaction is a unique violation, which is ErrConflict. An address that a claim took after the route asked is ErrAddressClaimed.
func (g GlobalTx) NodeInsert(n NewNode) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qNodeInsert, int16(n.Slot), n.Name, addrArg(n.DNSBind), addrArg(n.DNSAdv), addrArg(n.ProxyBind),
		addrArg(n.ProxyAdv), n.SPKI, addrArg(n.FreeBind), addrArg(n.FreeAdv), addrArg(n.PanelSource)).Scan(&id)
	return id, sanitizeNodeWrite(err)
}

// NodeMembership reads the rows a PairTable is built from: every node, every pair and the global pair (the nil
// uuid when none is set). It is the compiler's own read (CompilerNodes, CompilerPairs, CompilerGlobalPair), so the
// node routes and the compiler judge one reading of the rows and cannot disagree on it (P4 6.1).
func (g GlobalTx) NodeMembership() (nodes []MemberNode, pairs []MemberPair, global uuid.UUID, err error) {
	if nodes, err = g.CompilerNodes(); err != nil {
		return nil, nil, uuid.Nil, err
	}
	if pairs, err = g.CompilerPairs(); err != nil {
		return nil, nil, uuid.Nil, err
	}
	if global, err = g.CompilerGlobalPair(); err != nil {
		return nil, nil, uuid.Nil, err
	}
	return nodes, pairs, global, nil
}

// NodeRow is a node as GET /nodes shows it. version_info is the hub's latest Heartbeat summary, handed on
// as the JSON the hub wrote; the route reads the fields it knows and ignores the rest.
type NodeRow struct {
	ID           uuid.UUID
	Slot         int
	Name         string
	Status       string
	ResolveMode  string
	ProxyBlocked bool
	DNSBind      *netip.Addr
	DNSAdv       *netip.Addr
	ProxyBind    *netip.Addr
	ProxyAdv     *netip.Addr
	FreeBind     *netip.Addr
	FreeAdv      *netip.Addr
	// PanelSource is nodes.panel_source_ip, an opening of the panel host that only the node page shows (hostfw.PanelSource).
	PanelSource *netip.Addr
	// RoleHeld is nodes.role_held: the role check holds the node's Plain DNS until two probe rounds match (SC 5.2b).
	RoleHeld        bool
	SPKIHex         string
	CreatedAt       time.Time
	LastHeartbeatAt *time.Time
	VersionInfo     []byte
	AppliedSeq      int64
	ConfigHead      int64
	DNSWithdrawn    bool
	DNSHold         bool
	DNSLastFailback *time.Time
	DNSFlapUntil    *time.Time
	PairPeer        *uuid.UUID
	PendingRequests int
	// What the hub wrote of the node's return and drain (node_dns_state, 0103, T-542). DrainState is nil when the hub has written no
	// row for the node (it is pending, or the hub has not run since the migration), and then the page says "not reported yet".
	F3Unmet    []string
	F3DueAt    *time.Time
	DrainState *string
	DrainSince *time.Time
	// ProxyUnreachable is an open alert of kind proxy_unreachable keyed by the node (p4b-proxy 9.2, 11).
	ProxyUnreachable bool
}

const nodeColumns = `n.id, n.slot, n.name, n.status, n.resolve_mode, n.proxy_blocked,
  n.dns_bind_ip, n.dns_advertised_ip, n.proxy_bind_ip, n.proxy_advertised_ip, n.free_bind_ip, n.free_advertised_ip, n.role_held,
  n.panel_source_ip,
  COALESCE(encode(n.spki_sha256, 'hex'), ''), n.created_at, n.last_heartbeat_at, n.version_info, n.applied_seq,
  (SELECT COALESCE(max(l.seq), 0) FROM ctrlz.config_log l),
  n.dns_withdrawn, n.dns_hold, n.dns_last_failback_at, n.dns_flap_until,
  (SELECT CASE WHEN p.primary_node_id = n.id THEN p.fallback_node_id ELSE p.primary_node_id END
     FROM ctrlz.node_pairs p WHERE p.primary_node_id = n.id OR p.fallback_node_id = n.id ORDER BY p.id LIMIT 1),
  (SELECT count(*) FROM ctrlz.node_dns_requests r WHERE r.node_id = n.id AND r.state = 'pending'),
  s.f3_unmet, s.f3_due_at, s.drain_state, s.drain_since,
  EXISTS (SELECT 1 FROM ctrlz.alerts a WHERE a.kind = 'proxy_unreachable' AND a.resolved_at IS NULL AND a.params ->> 'key' = n.id::text)`

// nodeFrom joins the hub's state of the node; a node the hub has written no row for has NULLs.
const nodeFrom = `ctrlz.nodes n LEFT JOIN ctrlz.node_dns_state s ON s.node_id = n.id`

func scanNode(row pgx.Row) (NodeRow, error) {
	var n NodeRow
	var slot int16
	var pending int64
	err := row.Scan(&n.ID, &slot, &n.Name, &n.Status, &n.ResolveMode, &n.ProxyBlocked,
		scanAddr(&n.DNSBind), scanAddr(&n.DNSAdv), scanAddr(&n.ProxyBind), scanAddr(&n.ProxyAdv), scanAddr(&n.FreeBind), scanAddr(&n.FreeAdv), &n.RoleHeld,
		scanAddr(&n.PanelSource),
		&n.SPKIHex, &n.CreatedAt, &n.LastHeartbeatAt, &n.VersionInfo, &n.AppliedSeq, &n.ConfigHead,
		&n.DNSWithdrawn, &n.DNSHold, &n.DNSLastFailback, &n.DNSFlapUntil, &n.PairPeer, &pending,
		&n.F3Unmet, &n.F3DueAt, &n.DrainState, &n.DrainSince, &n.ProxyUnreachable)
	n.Slot, n.PendingRequests = int(slot), int(pending)
	n.DrainState = drainShown(n.DrainState, n.DrainSince, n.DNSWithdrawn, appclock.Now())
	return n, err
}

// drainDoneAfter is zone.Inputs().DrainDone (SC 8a.6: a withdrawn node's drain is done 360 s after it began); a test holds the two
// equal, because the store does not import the zone package for one number.
const drainDoneAfter = 360 * time.Second

// drainShown is the drain state the page shows. A row the hub left as "draining" and no hub has seen since (a restart or a change
// of the lease holder in the middle of the drain: the new hub cannot tell a drain from none and leaves the columns alone, GP-r1-1)
// would otherwise show "draining" for good, though "done" is nothing but the time since drain_since. So the read applies the same
// rule the hub does; a hub that has seen the drain writes "done" itself at the same moment, and a row that is "none" or "done"
// is never touched. A node that is advertised again is not promoted either: its stored "draining" is an old drain that no hub has
// cleared yet (the next tick of a hub that sees it advertised writes "none", GP-r3-1), and "its clients have moved" is not
// true of a node that is back in the answer (GW2-r1-3). A node that is not withdrawn cannot be told from one that is advertised
// again here, so the hub ends its old drain itself (HubNodeState.DrainSettled, GW2-r2-1).
func drainShown(state *string, since *time.Time, withdrawn bool, now time.Time) *string {
	if state == nil || *state != "draining" || since == nil || !withdrawn || now.Sub(*since) < drainDoneAfter {
		return state
	}
	done := "done"
	return &done
}

const qNodesPage = `SELECT ` + nodeColumns + ` FROM ` + nodeFrom + ` WHERE ($1::uuid IS NULL OR n.id > $1) ORDER BY n.id LIMIT $2`

// NodesPage lists nodes oldest first (at most four exist, D25; the page is the list's contract all the same).
func (g GlobalTx) NodesPage(after uuid.UUID, limit int) ([]NodeRow, error) {
	rows, err := g.tx.Query(g.ctx, qNodesPage, nilUUID(after), int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []NodeRow
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, n)
	}
	return out, sanitize(rows.Err())
}

const qNodeGet = `SELECT ` + nodeColumns + ` FROM ` + nodeFrom + ` WHERE n.id = $1`

// NodeGet reads one node.
func (g GlobalTx) NodeGet(id uuid.UUID) (NodeRow, bool, error) {
	n, err := scanNode(g.tx.QueryRow(g.ctx, qNodeGet, id))
	ok, err := notFound(err)
	return n, ok, err
}

const qNodeExists = `SELECT EXISTS (SELECT 1 FROM ctrlz.nodes WHERE id = $1)`

// NodeExists says whether a node row exists.
func (g GlobalTx) NodeExists(id uuid.UUID) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qNodeExists, id).Scan(&ok)
	return ok, sanitize(err)
}

const qNodeRemovedAudited = `SELECT EXISTS (SELECT 1 FROM ctrlz.audit_log WHERE action = 'node.remove' AND target = $1)`

// NodeRemovedAudited says whether the audit log records the removal of a node row. The reports of a node outlive its
// row (4.5), and this is how the route tells a removed node from an id that never existed.
func (g GlobalTx) NodeRemovedAudited(id uuid.UUID) (bool, error) {
	var ok bool
	err := g.tx.QueryRow(g.ctx, qNodeRemovedAudited, "node:"+id.String()).Scan(&ok)
	return ok, sanitize(err)
}

const qNodeRevokedProgress = `SELECT progress FROM ctrlz.admin_jobs
WHERE kind = 'node_revoked' AND params->'node_ids' @> to_jsonb($1::text) ORDER BY id DESC LIMIT 20`

// NodeRevokedProgress returns the progress documents of the node_revoked jobs that name a node (8, Revoked
// node): the worker records there the learned rows it could not delete. The documents are the worker's
// JSON, returned as it wrote them.
func (g GlobalTx) NodeRevokedProgress(node uuid.UUID) ([]json.RawMessage, error) {
	rows, err := g.tx.Query(g.ctx, qNodeRevokedProgress, node.String())
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var p []byte
		if err := rows.Scan(&p); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, json.RawMessage(p))
	}
	return out, sanitize(rows.Err())
}

// AddressGivenUpRow is an audit row that gave node addresses up (a node removed, or an advertised address
// edited), with the old addresses its params record.
type AddressGivenUpRow struct {
	ID     int64
	At     time.Time
	Action string
	Target string
	Params []byte
}

const qAddressesGivenUp = `SELECT id, at, action, COALESCE(target, ''), params FROM ctrlz.audit_log
WHERE action = ANY($1::text[]) ORDER BY id DESC LIMIT $2`

// AddressesGivenUpRows returns the newest audit rows of the given actions. The window of 30 days is the
// caller's: the clock of audit_log.at is the application's, so it is compared in Go, not here.
func (g GlobalTx) AddressesGivenUpRows(actions []string, limit int) ([]AddressGivenUpRow, error) {
	rows, err := g.tx.Query(g.ctx, qAddressesGivenUp, actions, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []AddressGivenUpRow
	for rows.Next() {
		var r AddressGivenUpRow
		if err := rows.Scan(&r.ID, &r.At, &r.Action, &r.Target, &r.Params); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qNodeAddressesHeld = `SELECT dns_advertised_ip, proxy_advertised_ip, free_advertised_ip FROM ctrlz.nodes`

// NodeAddressesHeld lists the advertised addresses the node rows hold now.
func (g GlobalTx) NodeAddressesHeld() ([]netip.Addr, error) {
	rows, err := g.tx.Query(g.ctx, qNodeAddressesHeld)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []netip.Addr
	for rows.Next() {
		var a [3]*netip.Addr
		if err := rows.Scan(scanAddr(&a[0]), scanAddr(&a[1]), scanAddr(&a[2])); err != nil {
			return nil, sanitize(err)
		}
		for _, p := range a {
			if p != nil {
				out = append(out, p.Unmap())
			}
		}
	}
	return out, sanitize(rows.Err())
}

// A host that has enrolled and waits for an admin's fingerprint entry (state pending_approval) already runs the node and has no nodes row yet;
// its address is only in node_enrollments, and it is the one a second host's resolver must not name either. UNION removes the repeat of an
// address both tables hold. A rejected, expired or issued record names no running host and is left out.
const qNodeFleetDNSIPs = `SELECT a FROM (
  SELECT dns_advertised_ip AS a FROM ctrlz.nodes WHERE status <> 'revoked' AND dns_advertised_ip IS NOT NULL
  UNION
  SELECT dns_advertised_ip FROM ctrlz.node_enrollments WHERE state = 'pending_approval' AND dns_advertised_ip IS NOT NULL
) u ORDER BY a`

// NodeFleetDNSIPs lists the advertised DNS_IP of every node that is not revoked and of every host that has enrolled and awaits its
// confirmation, once each, in address order. The install command hands them to a new node as --fleet-dns-ips (p6-ops 9.6, T-561): its host's
// resolver may not name one of them. A revoked node is left out, as in HubNodeAddrs: its row is kept for the record and its address may have
// been given up. At most four node rows exist (nodes_slot_range). The pending records have no count cap of their own, only the 24-hour expiry and the admin
// who creates the tokens; the install command carries them all (a dropped address would defeat the check) and the OpenAPI maxLength of
// 2048 on install_command is what bounds the line. A normal install (four nodes) is far inside it; only dozens of unconfirmed hosts at
// once pass it (O11b-r2-1, recorded, no product impact).
func (g GlobalTx) NodeFleetDNSIPs() ([]netip.Addr, error) {
	rows, err := g.tx.Query(g.ctx, qNodeFleetDNSIPs)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []netip.Addr
	for rows.Next() {
		var a *netip.Addr
		if err := rows.Scan(scanAddr(&a)); err != nil {
			return nil, sanitize(err)
		}
		if a != nil {
			out = append(out, a.Unmap())
		}
	}
	return out, sanitize(rows.Err())
}

// NodeVersion is an active node and the node_version of its last Heartbeat ("" when it has sent none).
type NodeVersion struct {
	ID      uuid.UUID
	Name    string
	Version string
}

const qActiveNodeVersions = `SELECT id, name, COALESCE(version_info ->> 'node_version', '') FROM ctrlz.nodes WHERE status = 'active' ORDER BY slot, id`

// ActiveNodeVersions lists the active nodes with the node_version of their last Heartbeat, for the gate of the free DNS switch (SC 5.2b,
// Mixed versions). Read in the transaction that writes the switch, after the settings row is locked.
func (g GlobalTx) ActiveNodeVersions() ([]NodeVersion, error) {
	rows, err := g.tx.Query(g.ctx, qActiveNodeVersions)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []NodeVersion
	for rows.Next() {
		var n NodeVersion
		if err := rows.Scan(&n.ID, &n.Name, &n.Version); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, n)
	}
	return out, sanitize(rows.Err())
}

// qOpenNodeAlertSince reads the open alerts of one kind keyed by a node. The key is text in params, so a row whose key is no uuid is
// left out here rather than failing a cast for every node. LIMIT is a ceiling (at most four nodes exist, D25, and the unique index
// alerts_open_key_uq allows one open alert per kind and key).
const qOpenNodeAlertSince = `SELECT a.params ->> 'key', a.created_at FROM ctrlz.alerts a
WHERE a.kind = $1::text AND a.resolved_at IS NULL AND a.params ->> 'key' IS NOT NULL ORDER BY a.created_at, a.id LIMIT 64`

// OpenNodeAlertSince says, for each node that has an open alert of the kind, when that alert was opened. A node with none is absent.
// The Xray page uses it for xray_down and nft_failed, to say since when a node's core is reported stopped. It only dates the state: an acknowledged alert
// is closed while the fault holds, so the state itself comes from version_info.xray_down and nft_failed.
func (g GlobalTx) OpenNodeAlertSince(kind HubAlertKind) (map[uuid.UUID]time.Time, error) {
	rows, err := g.tx.Query(g.ctx, qOpenNodeAlertSince, string(kind))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	out := map[uuid.UUID]time.Time{}
	for rows.Next() {
		var key string
		var at time.Time
		if err := rows.Scan(&key, &at); err != nil {
			return nil, sanitize(err)
		}
		if id, err := uuid.Parse(key); err == nil {
			out[id] = at
		}
	}
	return out, sanitize(rows.Err())
}
