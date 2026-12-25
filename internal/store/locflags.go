package store

import (
	"bytes"
	"slices"
	"time"

	"github.com/google/uuid"
)

// The worker's side of the location flags (docs/specs/p4b-proxy.md 6.3). A rule, folder, service or Default Rule that redirects
// to a location, to Auto or to Random carries location_unavailable while the location is outside the profile's set, so the node
// acts as Bypass for it and the page shows the mark. The statements write that one column and nothing else, and are the "system
// writers" of the P2 write path (p2-profiles.md 3.1): they take no profile lock and bump no version, because a flag is state the
// system derives, not content a person wrote. Each is bounded by one tenant and one profile, and each row it changes is a row whose
// flag differs from the value its target calls for, so a run that finds nothing wrong writes nothing.
//
// Each statement judges the target its row holds at the moment of the write, never one an earlier statement read. The worker takes no
// profile lock, so a person's write may commit in between; under READ COMMITTED the WHERE of an UPDATE that met such a write is
// judged again on the new row, and a judgement made in Go beforehand would instead land the flag of the old target on the new one.
//
// want of a row (the CASE in each statement): target_kind 'location' is unavailable when its location is not in the set ($3),
// 'auto' and 'random' when the set is empty ($4), anything else never.

const qLocFlagRules = `UPDATE ctrlz.rules SET location_unavailable = NOT location_unavailable WHERE tenant_id = $1 AND id = ANY (ARRAY(
  SELECT id FROM ctrlz.rules WHERE tenant_id = $1 AND profile_id = $2 AND location_unavailable IS DISTINCT FROM
    (CASE target_kind WHEN 'location' THEN NOT (target_location_id = ANY ($3::uuid[])) WHEN 'auto' THEN $4::boolean WHEN 'random' THEN $4::boolean ELSE false END)` + orderedUpdate + `))`

const qLocFlagFolders = `UPDATE ctrlz.rule_folders SET location_unavailable = NOT location_unavailable WHERE tenant_id = $1 AND id = ANY (ARRAY(
  SELECT id FROM ctrlz.rule_folders WHERE tenant_id = $1 AND profile_id = $2 AND location_unavailable IS DISTINCT FROM
    (CASE target_kind WHEN 'location' THEN NOT (target_location_id = ANY ($3::uuid[])) WHEN 'auto' THEN $4::boolean WHEN 'random' THEN $4::boolean ELSE false END)` + orderedUpdate + `))`

const qLocFlagDefault = `UPDATE ctrlz.profile_options SET default_location_unavailable = NOT default_location_unavailable WHERE tenant_id = $1 AND profile_id = $2 AND default_location_unavailable IS DISTINCT FROM
    (CASE default_target_kind WHEN 'location' THEN NOT (default_target_location_id = ANY ($3::uuid[])) WHEN 'auto' THEN $4::boolean WHEN 'random' THEN $4::boolean ELSE false END)`

// The locations a service may use ($4, and $5 when there are none) are its own: the profile's, limited by the regions of its catalog
// row. They depend on nothing in the tenant's row, so they can be computed first and the row judged here, like a rule.
const qLocFlagService = `UPDATE ctrlz.profile_services SET location_unavailable = NOT location_unavailable WHERE tenant_id = $1 AND profile_id = $2 AND service_slug = $3 AND location_unavailable IS DISTINCT FROM
    (CASE target_kind WHEN 'location' THEN NOT (target_location_id = ANY ($4::uuid[])) WHEN 'auto' THEN $5::boolean WHEN 'random' THEN $5::boolean ELSE false END)`

// LocFlagCounts is how many rows of each kind a recomputation changed.
type LocFlagCounts struct{ Rules, Folders, Default, Services int }

// Total is the number of rows changed.
func (c LocFlagCounts) Total() int { return c.Rules + c.Folders + c.Default + c.Services }

// LocationFlagsApply sets the flags of the rules, folders and Default Rule of a profile against the set of location ids (a
// profile's allowed set, which these three share), and returns what changed. The services are judged one by one, by
// LocationServiceFlag, because their set is limited by the regions of each.
func (t Tx) LocationFlagsApply(profile uuid.UUID, set []uuid.UUID) (c LocFlagCounts, err error) {
	if set == nil {
		set = []uuid.UUID{}
	}
	empty := len(set) == 0
	// One literal statement at each call: the lint of the write path reads the constant at the call (internal/lint, S1).
	tag, e := t.tx.Exec(t.ctx, qLocFlagRules, t.tenant, profile, set, empty)
	if e != nil {
		return c, sanitize(e)
	}
	c.Rules = int(tag.RowsAffected())
	if tag, e = t.tx.Exec(t.ctx, qLocFlagFolders, t.tenant, profile, set, empty); e != nil {
		return c, sanitize(e)
	}
	c.Folders = int(tag.RowsAffected())
	if tag, e = t.tx.Exec(t.ctx, qLocFlagDefault, t.tenant, profile, set, empty); e != nil {
		return c, sanitize(e)
	}
	c.Default = int(tag.RowsAffected())
	return c, nil
}

// LocationServiceFlag sets the flag of one service of a profile against the ids of the locations that service may use, and says
// whether the row changed.
func (t Tx) LocationServiceFlag(profile uuid.UUID, slug string, usable []uuid.UUID) (bool, error) {
	if usable == nil {
		usable = []uuid.UUID{}
	}
	tag, err := t.tx.Exec(t.ctx, qLocFlagService, t.tenant, profile, slug, usable, len(usable) == 0)
	if err != nil {
		return false, sanitize(err)
	}
	return tag.RowsAffected() > 0, nil
}

// ServiceLocationTarget is a service of a profile that redirects to a location, Auto or Random, with the regions its catalog row
// allows (nil: no limit). It carries neither the target nor the flag: the statement that writes judges those.
type ServiceLocationTarget struct {
	Slug    string
	Regions []string
}

const qLocServiceTargets = `SELECT s.service_slug, c.allowed_regions
FROM ctrlz.profile_services s JOIN ctrlz.catalog_service c ON c.slug = s.service_slug
WHERE s.tenant_id = $1 AND s.profile_id = $2 AND s.target_kind IN ('location', 'auto', 'random') ORDER BY s.service_slug`

// LocationServiceTargets lists the services of a profile that redirect to a location, Auto or Random, switched off ones included,
// as rules and folders are judged whether or not they are enabled. A disabled service is absent on the node, but the flag stays on
// its row, and switching it on again keeps the stored flag (the destination did not change) and asks for no recomputation: a row
// skipped while it was off would carry a stale flag until availability happened to change again (T-401-isolation-1).
func (t Tx) LocationServiceTargets(profile uuid.UUID) ([]ServiceLocationTarget, error) {
	rows, err := t.tx.Query(t.ctx, qLocServiceTargets, t.tenant, profile)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []ServiceLocationTarget
	for rows.Next() {
		var s ServiceLocationTarget
		if err := rows.Scan(&s.Slug, &s.Regions); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, s)
	}
	return out, sanitize(rows.Err())
}

const qLocHoldsTarget = `SELECT EXISTS (SELECT 1 FROM ctrlz.rules WHERE tenant_id = $1 AND profile_id = $2 AND target_kind IN ('location', 'auto', 'random'))
  OR EXISTS (SELECT 1 FROM ctrlz.rule_folders WHERE tenant_id = $1 AND profile_id = $2 AND target_kind IN ('location', 'auto', 'random'))
  OR EXISTS (SELECT 1 FROM ctrlz.profile_services WHERE tenant_id = $1 AND profile_id = $2 AND target_kind IN ('location', 'auto', 'random'))
  OR EXISTS (SELECT 1 FROM ctrlz.profile_options WHERE tenant_id = $1 AND profile_id = $2 AND default_target_kind IN ('location', 'auto', 'random'))`

// ProfileHoldsLocationTarget says whether any rule, folder, service or Default Rule of the profile redirects to a location, Auto or
// Random. Such a profile is compiled again whenever the availability of locations changes, because the blob carries the set of each
// Auto and Random target (6.2).
func (t Tx) ProfileHoldsLocationTarget(profile uuid.UUID) (bool, error) {
	var yes bool
	if err := t.tx.QueryRow(t.ctx, qLocHoldsTarget, t.tenant, profile).Scan(&yes); err != nil {
		return false, sanitize(err)
	}
	return yes, nil
}

const qWorkerProfileIDs = `SELECT id FROM ctrlz.profiles WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3`

// WorkerProfileIDs lists the profiles of the tenant after the id, at most limit, for a pass over all of them.
func (t Tx) WorkerProfileIDs(after uuid.UUID, limit int) ([]uuid.UUID, error) {
	return idRows(t.tx.Query(t.ctx, qWorkerProfileIDs, t.tenant, after, int32(limit)))
}

// ---------------------------------------------------------------------------
// The outbox of location_flags (6.3, "a profile's use changed").

const qLocFlagQueue = `INSERT INTO ctrlz.job_outbox (tenant_id, kind, args) VALUES ($1, 'location_flags', jsonb_build_object('profile_ids', $2::text[]))`

// LocationFlagsQueue asks the worker to recompute the flags of the profiles, in the transaction of the write that changed their use.
// It writes nothing for an empty list.
func (t Tx) LocationFlagsQueue(profiles []uuid.UUID) error {
	if len(profiles) == 0 {
		return nil
	}
	ids := make([]string, len(profiles))
	for i, p := range profiles {
		ids[i] = p.String()
	}
	if _, err := t.tx.Exec(t.ctx, qLocFlagQueue, t.tenant, ids); err != nil {
		return sanitize(err)
	}
	return nil
}

// LocFlagRow is one row of job_outbox of kind location_flags: the tenant is the column of the row, never a value of its args.
type LocFlagRow struct {
	Tenant   uuid.UUID
	ID       uuid.UUID
	Profiles []uuid.UUID
}

const qLocFlagOutbox = `SELECT tenant_id, id, COALESCE(ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(args -> 'profile_ids') = 'array' THEN args -> 'profile_ids' ELSE '[]'::jsonb END)), '{}')
FROM ctrlz.job_outbox WHERE kind = 'location_flags' AND id <> ALL (COALESCE($2::uuid[], '{}')) ORDER BY created_at, id LIMIT $1`

// LocFlagOutbox reads up to limit rows of kind location_flags, oldest first, leaving out the rows named in skip (the ones this pass
// has tried and failed, so that a page of rows that fail every time does not hide the rows behind it, B7-r2-1). It deletes nothing: the
// worker deletes a row after the recomputation it asked for, and a recomputation is a function of the state, so one that runs twice
// does no harm.
func (g GlobalTx) LocFlagOutbox(limit int, skip []uuid.UUID) ([]LocFlagRow, error) {
	rows, err := g.tx.Query(g.ctx, qLocFlagOutbox, int32(limit), skip)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []LocFlagRow
	for rows.Next() {
		var r LocFlagRow
		var raw []string
		if err := rows.Scan(&r.Tenant, &r.ID, &raw); err != nil {
			return nil, sanitize(err)
		}
		for _, s := range raw {
			if id, err := uuid.Parse(s); err == nil {
				r.Profiles = append(r.Profiles, id)
			}
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

// One DELETE by id, with no ordered locking subselect: ctrlz_worker holds S and D on job_outbox and no UPDATE, and SELECT ... FOR
// UPDATE needs it, so the locking form fails with 42501 and no row would ever be deleted (the same reason as qCompilerOutboxDelete).
// The ids are sorted in LocFlagOutboxDelete instead, and the only other deleters of a location_flags row are the cascade of
// a tenant purge and another worker running this drain, which sorts the same way.
const qLocFlagOutboxDelete = `DELETE FROM ctrlz.job_outbox WHERE kind = 'location_flags' AND id = ANY ($1::uuid[])`

// LocFlagOutboxDelete deletes the rows a pass has worked.
func (g GlobalTx) LocFlagOutboxDelete(ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	ids = slices.Clone(ids)
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	_, err := g.tx.Exec(g.ctx, qLocFlagOutboxDelete, ids)
	return sanitize(err)
}

// ---------------------------------------------------------------------------
// The compiler's read of availability (6.2).

// NodeLocation says a node has a location with an enabled config, by the location's wire id.
type NodeLocation struct {
	Node   uuid.UUID
	WireID uint16
}

const qCompilerAvailability = `SELECT a.node_id, l.wire_id FROM ctrlz.location_availability a JOIN ctrlz.locations l ON l.id = a.location_id ORDER BY a.node_id, l.wire_id`

// CompilerAvailability reads which node has which location, by wire id, for the bitmap of each pair.
func (g GlobalTx) CompilerAvailability() ([]NodeLocation, error) {
	rows, err := g.tx.Query(g.ctx, qCompilerAvailability)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []NodeLocation
	for rows.Next() {
		var n NodeLocation
		var w int32
		if err := rows.Scan(&n.Node, &w); err != nil {
			return nil, sanitize(err)
		}
		n.WireID = uint16(w)
		out = append(out, n)
	}
	return out, sanitize(rows.Err())
}

// ---------------------------------------------------------------------------
// The compiler's read of the block pages (6.2).

// CompilerBlockPage is a block_pages row with the bytes of its logo, as the compiler turns it into a BlockPage blob.
type CompilerBlockPage struct {
	Profile     uuid.UUID
	Title       string
	Message     string
	UnblockMode string // none, default or custom
	UnblockURL  string
	// Logo is the PNG the row's asset holds (the table is PNG only since 0105), empty for none.
	Logo []byte
}

const qCompilerBlockPages = `SELECT b.profile_id, COALESCE(b.title, ''), COALESCE(b.message, ''), b.unblock_mode, COALESCE(b.unblock_url, ''), a.bytes
FROM ctrlz.block_pages b JOIN ctrlz.profile_options o ON o.tenant_id = b.tenant_id AND o.profile_id = b.profile_id AND o.block_response = 'branded'
LEFT JOIN ctrlz.tenant_assets a ON a.tenant_id = b.tenant_id AND a.id = b.logo_asset_id
WHERE b.tenant_id = $1 ORDER BY b.profile_id`

// CompilerBlockPages reads the block page rows of the profiles whose block response is branded, with their logos: a page of a
// profile that is not branded is no blob, so its logo is not read. At most 20 logos of 256 KiB a tenant (3.2 item 10).
func (t Tx) CompilerBlockPages() ([]CompilerBlockPage, error) {
	rows, err := t.tx.Query(t.ctx, qCompilerBlockPages, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []CompilerBlockPage
	for rows.Next() {
		var p CompilerBlockPage
		if err := rows.Scan(&p.Profile, &p.Title, &p.Message, &p.UnblockMode, &p.UnblockURL, &p.Logo); err != nil {
			return nil, sanitize(err)
		}
		out = append(out, p)
	}
	return out, sanitize(rows.Err())
}

// ---------------------------------------------------------------------------
// The sweeps of 11 (daily, in the worker).

// The worker reads created_at of unblock_requests and id and created_at of tenant_assets, and deletes in both (3.2 items 9 and 10). It
// holds no tenant_id column of either and no UPDATE, so each statement is bounded by the tenant of its transaction (the policy); a row
// nobody else deletes (the sweep is the only deleter of an old row) needs no lock.
//
// The unblock sweep cannot name its rows by ctid: a system column has no ACL of its own, so reading it takes the table-level SELECT
// that the worker does not hold (42501, the red run of B7). It bounds the batch by the age of the limit-th oldest row instead.

const qUnblockSweep = `DELETE FROM ctrlz.unblock_requests WHERE created_at < $1::timestamptz AND created_at <= COALESCE((SELECT u.created_at FROM ctrlz.unblock_requests u WHERE u.created_at < $1::timestamptz ORDER BY u.created_at OFFSET $2::int - 1 LIMIT 1), $1::timestamptz)`

// UnblockSweep deletes the limit oldest unblock requests created before cutoff, whatever their status, and says how many. Rows that
// share the creation time of the limit-th go with it, so a batch can pass limit by that many; requests are written one at a time, so
// the overshoot is a handful at most.
func (t Tx) UnblockSweep(cutoff time.Time, limit int) (int, error) {
	if limit < 1 {
		return 0, nil
	}
	tag, err := t.tx.Exec(t.ctx, qUnblockSweep, cutoff, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

const qAssetSweep = `DELETE FROM ctrlz.tenant_assets a WHERE a.created_at < $1::timestamptz AND NOT EXISTS (SELECT 1 FROM ctrlz.block_pages b WHERE b.logo_asset_id = a.id) AND a.id = ANY (ARRAY(SELECT a.id FROM ctrlz.tenant_assets a WHERE a.created_at < $1::timestamptz
  AND NOT EXISTS (SELECT 1 FROM ctrlz.block_pages b WHERE b.logo_asset_id = a.id) ORDER BY a.id LIMIT $2))`

// AssetSweep deletes at most limit logos created before cutoff that no block page names, and says how many. No route deletes an asset,
// because a delete would edit the page of a locked profile (11): the sweep takes only what nothing names, a day after it was made so
// that an upload whose page is not saved yet is not taken from under its author.
func (t Tx) AssetSweep(cutoff time.Time, limit int) (int, error) {
	tag, err := t.tx.Exec(t.ctx, qAssetSweep, cutoff, int32(limit))
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}

// ---------------------------------------------------------------------------
// The alerts of a node that is revoked or removed.

// A cut Endpoint's alert is keyed by node and Endpoint, so it is found by the node in its params and not by its key.
const qAlertsCloseForNode = `UPDATE ctrlz.alerts SET resolved_at = now() WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.alerts WHERE resolved_at IS NULL
  AND (((params ->> 'key') = $1::text AND kind = ANY ($2::text[])) OR (kind = 'endpoint_dns_cut' AND (params ->> 'node_id') = $1::text))` + orderedUpdate + `))`

// AlertsCloseForNode closes the open alerts of P4b's kinds (11) and of its cut Endpoints (p4-nodes 7.6a) that belong to a node, as the admin
// whose route revokes or removes it:
// a node that is not a member any more has no condition to hold them open, and an alert about it would wait for an acknowledgement
// that nothing could cause. It says how many rows it closed.
func (g GlobalTx) AlertsCloseForNode(node uuid.UUID) (int, error) {
	kinds := []string{string(HubAlertNFTFailed), string(HubAlertXrayDown), string(HubAlertBlockKeyMissing), string(HubAlertGrantsFull), string(HubAlertXrayStuck),
		string(HubAlertLocationDown), string(HubAlertXrayUpgradeBlocked), string(HubAlertProxyUnreachable), string(HubAlertEndpointDNSCutMany)}
	tag, err := g.tx.Exec(g.ctx, qAlertsCloseForNode, node.String(), kinds)
	if err != nil {
		return 0, sanitize(err)
	}
	return int(tag.RowsAffected()), nil
}
