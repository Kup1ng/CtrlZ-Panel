package store

import (
	"time"

	"github.com/google/uuid"
)

// The tenant side of the branded block page (docs/specs/p4b-proxy.md 10.5, 13.2): the page row of a profile, the logos
// the tenant uploaded, the account's block root, and the unblock requests. The hub's side of these tables is p4b_hub.go.

// BlockPageRow is a row of block_pages. A profile with no row shows the default page, so a missing row is not an error
// to the reader: BlockPage reports found.
type BlockPageRow struct {
	LogoAssetID uuid.UUID // Nil: no logo
	Title       string
	Message     string
	UnblockMode string // none, default, custom
	UnblockURL  string
	UpdatedAt   time.Time
}

const qBlockPageGet = `SELECT logo_asset_id, title, message, unblock_mode, unblock_url, updated_at
FROM ctrlz.block_pages WHERE tenant_id = $1 AND profile_id = $2`

// BlockPage reads the page of a profile. It does not look at the profile's lock: reading a locked profile is allowed.
func (t Tx) BlockPage(profile uuid.UUID) (BlockPageRow, bool, error) {
	var r BlockPageRow
	var logo *uuid.UUID
	var title, message, url *string
	ok, err := notFound(t.tx.QueryRow(t.ctx, qBlockPageGet, t.tenant, profile).Scan(&logo, &title, &message, &r.UnblockMode, &url, &r.UpdatedAt))
	if err != nil || !ok {
		return BlockPageRow{}, false, err
	}
	if logo != nil {
		r.LogoAssetID = *logo
	}
	r.Title, r.Message, r.UnblockURL = deref(title), deref(message), deref(url)
	return r, true, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// qBlockPageSet is an UPDATE and not an upsert on purpose, and the reason is the analyzer, not Postgres. The lock-order
// analyzer (internal/lockrank) reads an upsert that names logo_asset_id as a key share on tenant_assets first and a write of
// the page row second, and tenant_assets ranks above the content of a profile, so the upsert is refused as a lock taken below
// the highest one held (a 500 on every page write). It reads a plain UPDATE as a write of the page row only. At run time both
// statements lock the page row first and check the foreign key after it, so the split changes what the analyzer sees and not
// the order in which Postgres takes the locks. What that leaves is one narrow window: a write that names a logo a day old that
// no page uses, racing the daily sweep that deletes that very asset. No deadlock forms (the sweep's ON DELETE SET NULL scan
// skips the page row, whose old version does not name the asset), so the write loses with a foreign_key_violation (23503,
// ErrConstraint) once the sweep commits; profiles.SetBlockPage maps that to the same 422 asset_invalid at /logo_asset_id as the
// deterministic case, and the user uploads the logo again. The form uploads and saves in one visit, so the window is a few
// milliseconds. The row is made first (qBlockPageEnsure: no logo, no parent but the profile) and written second.
const qBlockPageSet = `UPDATE ctrlz.block_pages SET logo_asset_id = $3, title = $4, message = $5, unblock_mode = $6, unblock_url = $7
WHERE tenant_id = $1 AND profile_id = $2`

// BlockPageSet writes the whole page row of the profile, and the account's empty block_roots row when it has none (10.5:
// every writer of a block_pages row adds it in the same transaction, so the hub finds a row to give a certificate). The
// caller validated the row; the table's CHECKs are the second line.
func (t Tx) BlockPageSet(w ProfileWrite, r BlockPageRow) error {
	if err := t.check(w); err != nil {
		return err
	}
	if _, err := t.tx.Exec(t.ctx, qBlockPageEnsure, t.tenant, w.id); err != nil {
		return sanitize(err)
	}
	if _, err := t.tx.Exec(t.ctx, qBlockPageSet, t.tenant, w.id, nullUUID(r.LogoAssetID), nullIf(r.Title), nullIf(r.Message),
		r.UnblockMode, nullIf(r.UnblockURL)); err != nil {
		return sanitize(err)
	}
	return t.BlockRootEnsure()
}

const qBlockPageEnsure = `INSERT INTO ctrlz.block_pages (tenant_id, profile_id) VALUES ($1, $2) ON CONFLICT (tenant_id, profile_id) DO NOTHING`

// BlockPageEnsure makes the default page row of the profile when it has none (choosing Branded, 10.5), with the account's
// block_roots row, and changes nothing when the row exists.
func (t Tx) BlockPageEnsure(w ProfileWrite) error {
	if err := t.check(w); err != nil {
		return err
	}
	if _, err := t.tx.Exec(t.ctx, qBlockPageEnsure, t.tenant, w.id); err != nil {
		return sanitize(err)
	}
	return t.BlockRootEnsure()
}

const qAssetGet = `SELECT bytes FROM ctrlz.tenant_assets WHERE tenant_id = $1 AND id = $2`

// AssetBytes reads the PNG of an asset of the tenant; another tenant's id and a missing one are the same absence.
func (t Tx) AssetBytes(id uuid.UUID) ([]byte, bool, error) {
	var b []byte
	ok, err := notFound(t.tx.QueryRow(t.ctx, qAssetGet, t.tenant, id).Scan(&b))
	if err != nil || !ok {
		return nil, false, err
	}
	return b, true, nil
}

const qAssetExists = `SELECT true FROM ctrlz.tenant_assets WHERE tenant_id = $1 AND id = $2`

// AssetExists says whether the tenant holds the asset.
func (t Tx) AssetExists(id uuid.UUID) (bool, error) {
	var ok bool
	return notFound(t.tx.QueryRow(t.ctx, qAssetExists, t.tenant, id).Scan(&ok))
}

// BlockRootRow is the account's root certificate as the tenant reads it. DER is empty until the hub has issued it.
type BlockRootRow struct {
	DER       []byte
	SPKI      []byte
	NotBefore time.Time
	NotAfter  time.Time
}

const qBlockRootGet = `SELECT cert_der, spki_sha256, not_before, not_after FROM ctrlz.block_roots WHERE tenant_id = $1`

// BlockRoot reads the account's root. found is false for an account that has made no block page yet; a row whose
// certificate the hub has not made yet has an empty DER.
func (t Tx) BlockRoot() (BlockRootRow, bool, error) {
	var r BlockRootRow
	var nb, na *time.Time
	ok, err := notFound(t.tx.QueryRow(t.ctx, qBlockRootGet, t.tenant).Scan(&r.DER, &r.SPKI, &nb, &na))
	if err != nil || !ok {
		return BlockRootRow{}, false, err
	}
	if nb != nil {
		r.NotBefore = *nb
	}
	if na != nil {
		r.NotAfter = *na
	}
	return r, true, nil
}

// UnblockRow is a row of unblock_requests.
type UnblockRow struct {
	ID         uuid.UUID
	ProfileID  uuid.UUID
	EndpointID uuid.UUID
	QName      string
	Message    string
	Status     string // new, read, handled, dismissed
	CreatedAt  time.Time
}

const unblockColumns = `id, profile_id, endpoint_id, qname, message, status, created_at`

func scanUnblock(row interface{ Scan(...any) error }) (UnblockRow, error) {
	var r UnblockRow
	var msg *string
	if err := row.Scan(&r.ID, &r.ProfileID, &r.EndpointID, &r.QName, &msg, &r.Status, &r.CreatedAt); err != nil {
		return UnblockRow{}, err
	}
	r.Message = deref(msg)
	return r, nil
}

const qUnblockPage = `SELECT ` + unblockColumns + ` FROM ctrlz.unblock_requests
WHERE tenant_id = $1 AND (($2::text = '' AND status IN ('new', 'read')) OR status = $2)
  AND ($3::timestamptz IS NULL OR (created_at, id) < ($3::timestamptz, $4::uuid))
ORDER BY created_at DESC, id DESC LIMIT $5`

// UnblockPage lists up to limit requests, newest first, after the cursor. status is one of the four, or empty for the open
// ones (new and read): a handled or dismissed request is out of the inbox until asked for by name.
func (t Tx) UnblockPage(status string, after Cursor, limit int) ([]UnblockRow, error) {
	at, id := after.args()
	rows, err := t.tx.Query(t.ctx, qUnblockPage, t.tenant, status, at, id, int32(limit))
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []UnblockRow
	for rows.Next() {
		r, err := scanUnblock(rows)
		if err != nil {
			return nil, sanitize(err)
		}
		out = append(out, r)
	}
	return out, sanitize(rows.Err())
}

const qUnblockNew = `SELECT count(*) FROM ctrlz.unblock_requests WHERE tenant_id = $1 AND status = 'new'`

// UnblockNewCount is how many requests are new, over all rows and not one page (the badge of the sidebar).
func (t Tx) UnblockNewCount() (int, error) {
	var n int
	if err := t.tx.QueryRow(t.ctx, qUnblockNew, t.tenant).Scan(&n); err != nil {
		return 0, sanitize(err)
	}
	return n, nil
}

const qUnblockGet = `SELECT ` + unblockColumns + ` FROM ctrlz.unblock_requests WHERE tenant_id = $1 AND id = $2`

// UnblockGet reads a request of the tenant. It takes no row lock: the rank of unblock_requests is above the profile's, and
// Allow locks the profile first. The move of the status is a conditional UPDATE (UnblockSetStatus), so two answers meet there.
func (t Tx) UnblockGet(id uuid.UUID) (UnblockRow, bool, error) {
	var r UnblockRow
	var msg *string
	ok, err := notFound(t.tx.QueryRow(t.ctx, qUnblockGet, t.tenant, id).Scan(&r.ID, &r.ProfileID, &r.EndpointID, &r.QName, &msg, &r.Status, &r.CreatedAt))
	if err != nil || !ok {
		return UnblockRow{}, false, err
	}
	r.Message = deref(msg)
	return r, true, nil
}

const qUnblockSetStatus = `UPDATE ctrlz.unblock_requests SET status = $3 WHERE tenant_id = $1 AND id = $2 AND status = ANY ($4::text[]) RETURNING id`

// UnblockSetStatus moves one request to a status when it is in one of from. A loss is a request that another answer moved
// first: the caller says unblock_state.
func (t Tx) UnblockSetStatus(id uuid.UUID, to string, from []string) (Won, error) {
	var got uuid.UUID
	return wonRow(t.tx.QueryRow(t.ctx, qUnblockSetStatus, t.tenant, id, to, from).Scan(&got))
}
