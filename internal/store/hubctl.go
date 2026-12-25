package store

import (
	"context"
	"math"
	"net/netip"
	"time"

	"github.com/google/uuid"
)

// The hub's reads for the Control stream and the transfer RPCs (p4-nodes 5.2, 6.4, 6.5). Each is one
// read-only transaction of the pool the caller holds; which pool that is stays the wiring's decision (5.7).
// Nothing here writes, and nothing here is tenant-scoped: the log, the snapshots and the node rows are the
// panel's own state, which the hub role may read and no tenant may.

// HubLogHead is the part of a log row the rollout and the head need: no payload.
type HubLogHead struct {
	Seq   uint64
	Class string
	Hash  []byte
}

const qHubLogHeads = `SELECT seq, class, entry_hash FROM ctrlz.config_log WHERE seq > $1 ORDER BY seq LIMIT $2`

// HubLogHeads reads up to limit rows after seq, oldest first, without their payloads. The 500 ms poll of the log
// uses it, so an entry of 15 MiB costs the poll a hash and not 15 MiB.
func (s *Store) HubLogHeads(ctx context.Context, after uint64, limit int) (out []HubLogHead, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubLogHeads, int64(after), int32(limit))
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var h HubLogHead
			var seq int64
			if err := rows.Scan(&seq, &h.Class, &h.Hash); err != nil {
				return sanitize(err)
			}
			h.Seq = uint64(seq)
			out = append(out, h)
		}
		return sanitize(rows.Err())
	})
	return out, err
}

const qHubLogHash = `SELECT entry_hash FROM ctrlz.config_log WHERE seq = $1`

// HubLogHash is the hash of one entry, found false when the log has no such seq (pruned or not written).
func (s *Store) HubLogHash(ctx context.Context, seq uint64) (hash []byte, found bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		found, err = notFound(g.tx.QueryRow(g.ctx, qHubLogHash, int64(seq)).Scan(&hash))
		return err
	})
	return hash, found, err
}

// The payload of an entry can be 16 MiB and a LIMIT of 200 entries could make Postgres detoast and send gigabytes that the byte cap
// then discards (H-r1-7). So the range is chosen by size first: qHubLogSizes reads the lengths, which Postgres takes from the
// TOAST pointer without detoasting, and qHubLogEntries reads the payloads of the rows that stay inside the cap.
const (
	qHubLogSizes   = `SELECT seq, octet_length(payload) FROM ctrlz.config_log WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3`
	qHubLogEntries = `SELECT seq, class, prev_hash, entry_hash, payload FROM ctrlz.config_log WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3`
)

// HubLogEntries reads entries with seq in (after, upTo], oldest first, at most limit of them and stopping once
// maxBytes of payload were chosen (the entry that crosses the line is kept: one entry may be larger than the cap, and
// a node that got none would never move). Only the payloads of the chosen entries leave the database.
func (s *Store) HubLogEntries(ctx context.Context, after, upTo uint64, limit, maxBytes int) (out []LogRow, err error) {
	if upTo <= after {
		return nil, nil
	}
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true, Isolation: RepeatableRead}, func(g GlobalTx) error {
		rows, err := g.tx.Query(g.ctx, qHubLogSizes, int64(after), int64(upTo), int32(limit))
		if err != nil {
			return sanitize(err)
		}
		var cut int64
		var n int32
		total := 0
		for rows.Next() {
			var seq int64
			var size int32
			if err := rows.Scan(&seq, &size); err != nil {
				rows.Close()
				return sanitize(err)
			}
			cut = seq
			n++
			if total += int(size); total >= maxBytes {
				break
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		if n == 0 {
			return nil
		}
		rows, err = g.tx.Query(g.ctx, qHubLogEntries, int64(after), cut, n)
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r LogRow
			var seq int64
			if err := rows.Scan(&seq, &r.Class, &r.PrevHash, &r.EntryHash, &r.Payload); err != nil {
				return sanitize(err)
			}
			r.Seq = uint64(seq)
			out = append(out, r)
		}
		return sanitize(rows.Err())
	})
	return out, err
}

// HubSnapshots lists the newest snapshot rows, newest first.
func (s *Store) HubSnapshots(ctx context.Context, limit int) (out []SnapshotRow, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) (err error) {
		out, err = g.CompilerSnapshots(limit)
		return err
	})
	return out, err
}

// HubMembership is what the rollout order is made from: every node row, the pairs and the global pair.
type HubMembership struct {
	Nodes  []MemberNode
	Pairs  []MemberPair
	Global uuid.UUID
}

// HubMembership reads the rows in one snapshot, so a pair that names a node is read with that node.
func (s *Store) HubMembership(ctx context.Context) (m HubMembership, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true, Isolation: RepeatableRead}, func(g GlobalTx) (err error) {
		if m.Nodes, err = g.CompilerNodes(); err != nil {
			return err
		}
		if m.Pairs, err = g.CompilerPairs(); err != nil {
			return err
		}
		m.Global, err = g.CompilerGlobalPair()
		return err
	})
	return m, err
}

const qHubFreeDNS = `SELECT enabled, version FROM ctrlz.free_dns_settings`

// HubFreeDNS reads the switch and its version (5.2a, Turning it off fast).
func (s *Store) HubFreeDNS(ctx context.Context) (enabled bool, version uint64, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		var v int64
		if err := g.tx.QueryRow(g.ctx, qHubFreeDNS).Scan(&enabled, &v); err != nil {
			return sanitize(err)
		}
		version = uint64(v)
		return nil
	})
	return enabled, version, err
}

// HubUpstream is a node_upstreams row as NodeConfig needs it.
type HubUpstream struct {
	ID        uuid.UUID
	Group     string
	Position  int
	Kind      string
	Address   string
	Bootstrap netip.Addr // invalid when the row has none
	TLSName   string
	TimeoutMS int
	HealthSec int
	Trusted   bool
	ViaWire   int // locations.wire_id of via_location_id, 0 for none
}

// HubRule is a node_resolver_rules row.
type HubRule struct {
	Position  int
	MatchType string
	Value     string
	Group     string
	Final     bool
	// ServiceWire is the wire id of the service a geosite rule names by its slug (p6-catalog 11.4), 0 for any other rule and for a slug the
	// catalogue does not hold. The builder writes geosite:svc-<wire> in its place, so a node never needs the slug table.
	ServiceWire uint32
}

// HubConfigRead is everything one NodeConfig is built from, read in one snapshot together with the row's status and
// key, so a node that was revoked a moment ago is never handed a config built before it (4.4).
type HubConfigRead struct {
	Found     bool
	Status    string
	SPKI      []byte
	DNSBind   netip.Addr
	DNSAdv    netip.Addr
	ProxyBind netip.Addr
	ProxyAdv  netip.Addr
	// FreeBind and FreeAdv are the FREE_IP pair (SC 5.2b); both invalid when the node has none.
	FreeBind    netip.Addr
	FreeAdv     netip.Addr
	ResolveMode string
	Upstreams   []HubUpstream
	Rules       []HubRule
	// PanelHost and AdminHost are the requested hosts, AppliedPanelHost and AppliedAdminHost the ones `ctrlz domain-apply` put in force. They differ
	// between a change in the panel and the run of the apply step, and both names are ours in that time.
	PanelHost        string
	AdminHost        string
	AppliedPanelHost string
	AppliedAdminHost string
	DNSZone          string
	PrevZone         string
	PrevUntil        time.Time
	// ConfigSent is the highest NodeConfig version the hub ever sent this node (version_info.config_version_sent, p4-nodes 3.2 item 8),
	// 0 for a node that was never sent one. It is the floor a restarted hub starts from, since the version the node reports is the one
	// dns runs on and trails what the node applied while a dns restart is owed (4.4 L1).
	ConfigSent uint64
	// P4b (p4b-proxy 11): what NodeConfig carries besides the addresses. XrayRev is the counter every write of a config steps.
	// XraySchemaVersion is the release the node last
	// reported (version_info.xray_version): the hub copies it, so a config is validated against what the node has. GrantWidth and
	// ProbeURLs are the one row of proxy_settings.
	XrayRev           int64
	XraySchemaVersion string
	GrantWidth        string
	ProbeURLs         []string
	// Xray are the enabled configs of the node, set by the caller that reads the rev (the Control stream keeps them while XrayRev is
	// the same). It is not part of this read: the fragments are credentials of exits, up to 2 MiB, and are read again only when
	// the counter moved.
	Xray []NodeConfigRow
	// Wanted is NodeConfig.wanted_bundles (p6-ops 7.1), read in the same snapshot as the rest.
	Wanted []HubWanted
	// TargetVersion is nodes.target_version (p7-admin-ops 10.3): the version of the node bundle the admin asked this node to run, 0 for none.
	// It is NodeConfig.node_target_version, and while it is set it replaces the node's own want of kind node in Wanted.
	TargetVersion uint64
}

// HubWanted is a kind and version a node may fetch.
type HubWanted struct {
	Kind    string
	Version uint64
}

// The active geoip and dnsroot are every node's. A node's own want of xray, unbound or os_debs counts while that version is staged or
// active, so a version the worker dropped, failed or put aside as previous is not offered, and a want for a version that does not exist is
// nothing. The kind node has two sources (p7-admin-ops 10.3): while nodes.target_version is set it is the target, under the same staged or
// active rule, and the node's own want of node is not offered at all; with no target it is the own want, as before P7. A target whose bundle
// is not held therefore offers no node bundle, and never falls back to the want that the admin replaced. Eight rows at most: the kinds are a
// closed list of six and each kind comes from one row.
const qHubWanted = `SELECT kind, version FROM ctrlz.bundles WHERE kind IN ('geoip', 'dnsroot') AND state = 'active'
UNION ALL
SELECT w.kind, w.version FROM ctrlz.node_bundle_wants w
JOIN ctrlz.bundles b ON b.kind = w.kind AND b.version = w.version AND b.state IN ('staged', 'active')
WHERE w.node_id = $1 AND (w.kind IN ('xray', 'unbound', 'os_debs')
  OR (w.kind = 'node' AND NOT EXISTS (SELECT 1 FROM ctrlz.nodes t WHERE t.id = $1 AND t.target_version IS NOT NULL)))
UNION ALL
SELECT b.kind, b.version FROM ctrlz.nodes t
JOIN ctrlz.bundles b ON b.kind = 'node' AND b.version = t.target_version AND b.state IN ('staged', 'active')
WHERE t.id = $1
ORDER BY 1 LIMIT 8`

func hubWantedIn(g GlobalTx, node uuid.UUID) ([]HubWanted, error) {
	rows, err := g.tx.Query(g.ctx, qHubWanted, node)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []HubWanted
	for rows.Next() {
		var w HubWanted
		var v int64
		if err := rows.Scan(&w.Kind, &v); err != nil {
			return nil, sanitize(err)
		}
		if v > 0 {
			w.Version = uint64(v)
			out = append(out, w)
		}
	}
	return out, sanitize(rows.Err())
}

// HubWantedBundles is what FetchBundle asks at each call (p6-ops 7.1): the node's wanted_bundles as of now, so a want that was taken away, or a
// version that stopped being staged or active, ends the node's access to it at the next file. It is read on the outside pool, which is the
// pool of what a node can cause.
func (s *Store) HubWantedBundles(ctx context.Context, node uuid.UUID) (out []HubWanted, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) (err error) {
		out, err = hubWantedIn(g, node)
		return err
	})
	return out, err
}

const qHubConfigNode = `SELECT status, spki_sha256, COALESCE(host(dns_bind_ip), ''), COALESCE(host(dns_advertised_ip), ''),
  COALESCE(host(proxy_bind_ip), ''), COALESCE(host(proxy_advertised_ip), ''), COALESCE(host(free_bind_ip), ''), COALESCE(host(free_advertised_ip), ''),
  resolve_mode, COALESCE((version_info ->> 'config_version_sent')::bigint, 0), xray_rev, COALESCE(version_info ->> 'xray_version', ''),
  COALESCE(target_version, 0)
FROM ctrlz.nodes WHERE id = $1`

const qHubConfigUpstreams = `SELECT u.id, u.group_name, u.position, u.kind, u.address, COALESCE(host(u.bootstrap_ip), ''), COALESCE(u.tls_name, ''),
  u.timeout_ms, u.health_interval_s, u.trusted, COALESCE(l.wire_id, 0)
FROM ctrlz.node_upstreams u LEFT JOIN ctrlz.locations l ON l.id = u.via_location_id
WHERE u.node_id = $1 ORDER BY u.group_name, u.position`

// The join resolves a geosite slug in the same snapshot as the rest of the config. catalog_service.slug is the primary key, so a rule gets at most
// one wire id and the rows of a node are neither multiplied nor lost. geosite:ir is never a service tag, even if a row with that slug got in (11.6).
const qHubConfigRules = `SELECT r.position, r.match_type, COALESCE(r.match_value, ''), r.target_group, r.final_default, COALESCE(s.wire_id, 0)
FROM ctrlz.node_resolver_rules r
LEFT JOIN ctrlz.catalog_service s ON r.match_type = 'geosite' AND r.match_value = 'geosite:' || s.slug AND s.slug <> 'ir'
WHERE r.node_id = $1 ORDER BY r.position`

const qHubConfigDomain = `SELECT COALESCE(panel_host, ''), COALESCE(admin_host, ''), COALESCE(applied_panel_host, ''), COALESCE(applied_admin_host, ''),
  COALESCE(dns_zone, ''), COALESCE(prev_dns_zone, ''), transition_until FROM ctrlz.domain_settings`

func addrOf(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a
}

// HubConfigLoad reads the rows of one node's NodeConfig. Found is false for a node that is gone.
func (s *Store) HubConfigLoad(ctx context.Context, id uuid.UUID) (r HubConfigRead, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true, Isolation: RepeatableRead}, func(g GlobalTx) error {
		var a, b, c, d, fb, fa string
		var sent, target int64
		ok, err := notFound(g.tx.QueryRow(g.ctx, qHubConfigNode, id).Scan(&r.Status, &r.SPKI, &a, &b, &c, &d, &fb, &fa, &r.ResolveMode, &sent, &r.XrayRev, &r.XraySchemaVersion, &target))
		if err != nil || !ok {
			return err
		}
		r.Found = true
		r.ConfigSent = uint64(max(sent, 0))
		r.TargetVersion = uint64(max(target, 0))
		r.DNSBind, r.DNSAdv, r.ProxyBind, r.ProxyAdv = addrOf(a), addrOf(b), addrOf(c), addrOf(d)
		r.FreeBind, r.FreeAdv = addrOf(fb), addrOf(fa)
		rows, err := g.tx.Query(g.ctx, qHubConfigUpstreams, id)
		if err != nil {
			return sanitize(err)
		}
		for rows.Next() {
			var u HubUpstream
			var boot string
			var pos, to, hs, via int32
			if err := rows.Scan(&u.ID, &u.Group, &pos, &u.Kind, &u.Address, &boot, &u.TLSName, &to, &hs, &u.Trusted, &via); err != nil {
				rows.Close()
				return sanitize(err)
			}
			u.Position, u.TimeoutMS, u.HealthSec, u.ViaWire, u.Bootstrap = int(pos), int(to), int(hs), int(via), addrOf(boot)
			r.Upstreams = append(r.Upstreams, u)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return sanitize(err)
		}
		rr, err := g.tx.Query(g.ctx, qHubConfigRules, id)
		if err != nil {
			return sanitize(err)
		}
		for rr.Next() {
			var x HubRule
			var pos int32
			var wireID int64
			if err := rr.Scan(&pos, &x.MatchType, &x.Value, &x.Group, &x.Final, &wireID); err != nil {
				rr.Close()
				return sanitize(err)
			}
			x.Position = int(pos)
			if wireID > 0 && wireID <= math.MaxUint32 {
				x.ServiceWire = uint32(wireID)
			}
			r.Rules = append(r.Rules, x)
		}
		rr.Close()
		if err := rr.Err(); err != nil {
			return sanitize(err)
		}
		if err := g.tx.QueryRow(g.ctx, qHubProxySettings).Scan(&r.GrantWidth, &r.ProbeURLs); err != nil {
			return sanitize(err)
		}
		var until *time.Time
		if err := g.tx.QueryRow(g.ctx, qHubConfigDomain).Scan(&r.PanelHost, &r.AdminHost, &r.AppliedPanelHost, &r.AppliedAdminHost, &r.DNSZone, &r.PrevZone, &until); err != nil {
			return sanitize(err)
		}
		if until != nil {
			r.PrevUntil = *until
		}
		r.Wanted, err = hubWantedIn(g, id)
		return err
	})
	return r, err
}

const qHubLease = `INSERT INTO ctrlz.leases AS l (name, holder, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3::int))
ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
WHERE l.holder = EXCLUDED.holder OR l.expires_at <= now()
RETURNING name`

// HubLeaseTake takes or renews the named lease for holder, secs seconds, and says whether the holder has it now. It is the
// same statement every lease of the panel uses (a lease is only ever taken or renewed through it), and the hub runs it
// on its lease pool alone (5.7).
func (s *Store) HubLeaseTake(ctx context.Context, name, holder string, secs int) (held bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		var got string
		held, err = notFound(g.tx.QueryRow(g.ctx, qHubLease, name, holder, int32(secs)).Scan(&got))
		return err
	})
	return held, err
}

const qHubLogLatest = `SELECT seq, class, entry_hash FROM ctrlz.config_log ORDER BY seq DESC LIMIT 1`

// HubLogLatest is the newest entry, found false for an empty log. The hub reads it once at start, so its rollout begins at the
// head and only what is written after it is walked node by node (a restart sets every cursor to the release point, 6.4).
func (s *Store) HubLogLatest(ctx context.Context) (h HubLogHead, found bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		var seq int64
		found, err = notFound(g.tx.QueryRow(g.ctx, qHubLogLatest).Scan(&seq, &h.Class, &h.Hash))
		h.Seq = uint64(seq)
		return err
	})
	return h, found, err
}
