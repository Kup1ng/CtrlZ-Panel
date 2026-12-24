package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/assets"
	"github.com/Kup1ng/CtrlZ-Panel/internal/blockroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The routes of the branded block page (docs/specs/p4b-proxy.md 13.2): the page row of a profile, the logo upload, the root
// certificate of the account and the inbox of unblock requests. No SQL is written here: the page goes through
// internal/profiles (the guard and the outbox mark), the logo through internal/assets, and a request's status and the empty
// root through the store's own statements.

// blockPageOut is the response of a page row. A profile with no row shows the default page.
func blockPageOut(r store.BlockPageRow, found bool) gen.BlockPage {
	if !found {
		return gen.BlockPage{UnblockMode: gen.BlockPageUnblockModeNone}
	}
	out := gen.BlockPage{Title: strp(r.Title), Message: strp(r.Message), UnblockMode: gen.BlockPageUnblockMode(r.UnblockMode), UnblockUrl: strp(r.UnblockURL), LogoAssetId: uidp(r.LogoAssetID)}
	if !r.UpdatedAt.IsZero() {
		t := r.UpdatedAt
		out.UpdatedAt = &t
	}
	return out
}

// GetBlockPage is GET /profiles/{id}/block-page.
func (s *Server) GetBlockPage(ctx context.Context, req gen.GetBlockPageRequestObject) (gen.GetBlockPageResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.BlockPage
	err = s.readTenant(ctx, pr.TenantID, func(tx store.Tx) error {
		if err := s.requireProfile(tx, uuid.UUID(req.Id)); err != nil {
			return err
		}
		row, found, err := tx.BlockPage(uuid.UUID(req.Id))
		out = blockPageOut(row, found)
		return err
	})
	return gen.GetBlockPage200JSONResponse(out), err
}

// PutBlockPage is PUT /profiles/{id}/block-page.
func (s *Server) PutBlockPage(ctx context.Context, req gen.PutBlockPageRequestObject) (gen.PutBlockPageResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	logo, err := bodyID(b.LogoAssetId)
	if err != nil {
		return nil, err
	}
	in := profiles.BlockPageIn{Title: str(b.Title), Message: str(b.Message), LogoAssetID: logo, UnblockMode: string(b.UnblockMode), UnblockURL: str(b.UnblockUrl)}
	var out gen.BlockPage
	err = s.writeTx(ctx, pr.TenantID, func(tx store.Tx) error {
		row, err := s.prof.SetBlockPage(tx, uuid.UUID(req.Id), in)
		out = blockPageOut(row, err == nil)
		return err
	})
	return gen.PutBlockPage200JSONResponse(out), err
}

// UploadAsset is POST /assets. The image is decoded before the transaction opens: the decode waits for one of two slots of the
// process, and a transaction that waited there would hold its connection and its locks through the queue. The pipeline's heavy
// path already admits one such request of a tenant at a time (the place of 6.5), so no tenant holds both slots.
func (s *Server) UploadAsset(ctx context.Context, req gen.UploadAssetRequestObject) (gen.UploadAssetResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(req.Body.Data)
	if err != nil {
		return nil, assetError(assets.ErrInvalid)
	}
	logo, err := assets.Normalize(ctx, raw)
	if err != nil {
		return nil, assetError(err)
	}
	var id uuid.UUID
	err = s.writeTx(ctx, pr.TenantID, func(tx store.Tx) (e error) {
		id, e = assets.Store(tx, logo)
		return e
	})
	if err != nil {
		return nil, assetError(err)
	}
	return gen.UploadAsset201JSONResponse{Id: openapi_types.UUID(id), Size: len(logo.PNG())}, nil
}

// assetError maps the refusals of internal/assets to the codes of 13.2; anything else goes the way of every other route (a
// context that ended while the decode waited is a client that left, not a refusal).
func assetError(err error) error {
	switch {
	case errors.Is(err, assets.ErrInvalid):
		return httpx.New(http.StatusUnprocessableEntity, httpx.CodeAssetInvalid)
	case errors.Is(err, assets.ErrLimit):
		return httpx.New(http.StatusConflict, httpx.CodeAssetLimit)
	}
	return profileError(err)
}

// rawResponse is a response the document gives no schema: an image or a certificate file.
type rawResponse struct {
	contentType string
	disposition string
	body        []byte
	private     bool
}

func (r rawResponse) write(w http.ResponseWriter) error {
	h := w.Header()
	h.Set("Content-Type", r.contentType)
	h.Set("Content-Length", strconv.Itoa(len(r.body)))
	h.Set("X-Content-Type-Options", "nosniff")
	if r.private {
		h.Set("Cache-Control", "private, no-store")
	}
	if r.disposition != "" {
		h.Set("Content-Disposition", r.disposition)
	}
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(r.body)
	return err
}

type assetResponse struct{ rawResponse }

func (r assetResponse) VisitGetAssetResponse(w http.ResponseWriter) error { return r.write(w) }

type certFileResponse struct{ rawResponse }

func (r certFileResponse) VisitDownloadBlockCertificateResponse(w http.ResponseWriter) error {
	return r.write(w)
}

var (
	_ gen.GetAssetResponseObject                 = assetResponse{}
	_ gen.DownloadBlockCertificateResponseObject = certFileResponse{}
)

// GetAsset is GET /assets/{id}: the bytes of an image the tenant uploaded, which assets.Store made. Every asset is a PNG.
func (s *Server) GetAsset(ctx context.Context, req gen.GetAssetRequestObject) (gen.GetAssetResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var png []byte
	err = s.readTenant(ctx, pr.TenantID, func(tx store.Tx) error {
		b, ok, err := tx.AssetBytes(uuid.UUID(req.Id))
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		png = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	return assetResponse{rawResponse{contentType: "image/png", body: png, private: true}}, nil
}

// blockRoot reads the root of the account. A row with no certificate yet is not ready, like no row.
func (s *Server) blockRoot(ctx context.Context, tenant uuid.UUID) (store.BlockRootRow, error) {
	var row store.BlockRootRow
	err := s.readTenant(ctx, tenant, func(tx store.Tx) error {
		r, ok, err := tx.BlockRoot()
		if err != nil {
			return err
		}
		if !ok || len(r.DER) == 0 {
			return httpx.New(http.StatusConflict, httpx.CodeNotReady)
		}
		row = r
		return nil
	})
	return row, err
}

// GetBlockCertificate is GET /block-page/certificate.
func (s *Server) GetBlockCertificate(ctx context.Context, _ gen.GetBlockCertificateRequestObject) (gen.GetBlockCertificateResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.blockRoot(ctx, pr.TenantID)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(row.DER)
	return gen.GetBlockCertificate200JSONResponse{Fingerprint: hex.EncodeToString(sum[:]), NotBefore: row.NotBefore, NotAfter: row.NotAfter}, nil
}

// EnsureBlockCertificate is POST /block-page/certificate, which the certificate section calls when there is no root to show: an
// account that never made a block page can still be sent to the temporary page of a location that is down (p4b-proxy 6.5), and
// its certificate is to be installed before then. It only adds the empty row the hub fills; a GET does not, because a read
// token and a read must change nothing.
func (s *Server) EnsureBlockCertificate(ctx context.Context, _ gen.EnsureBlockCertificateRequestObject) (gen.EnsureBlockCertificateResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.writeTx(ctx, pr.TenantID, func(tx store.Tx) error { return tx.BlockRootEnsure() }); err != nil {
		return nil, err
	}
	return gen.EnsureBlockCertificate204Response{}, nil
}

// DownloadBlockCertificate is GET /block-page/certificate/{format}. It is served only here, over the panel's HTTPS: a copy on
// the block page could be replaced on the path (10.3).
func (s *Server) DownloadBlockCertificate(ctx context.Context, req gen.DownloadBlockCertificateRequestObject) (gen.DownloadBlockCertificateResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.blockRoot(ctx, pr.TenantID)
	if err != nil {
		return nil, err
	}
	f, err := blockroot.Render(blockroot.Format(req.Format), pr.TenantID, row.DER)
	if err != nil {
		if errors.Is(err, blockroot.ErrFormat) {
			return nil, httpx.BadRequest()
		}
		return nil, httpx.Internal()
	}
	return certFileResponse{rawResponse{contentType: f.ContentType, disposition: `attachment; filename="` + f.Name + `"`, body: f.Data, private: true}}, nil
}

func unblockOut(r store.UnblockRow) gen.UnblockRequest {
	return gen.UnblockRequest{Id: openapi_types.UUID(r.ID), ProfileId: openapi_types.UUID(r.ProfileID), EndpointId: openapi_types.UUID(r.EndpointID),
		Qname: r.QName, Message: strp(r.Message), Status: gen.UnblockRequestStatus(r.Status), CreatedAt: r.CreatedAt}
}

// ListUnblockRequests is GET /unblock-requests.
func (s *Server) ListUnblockRequests(ctx context.Context, req gen.ListUnblockRequestsRequestObject) (gen.ListUnblockRequestsResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	cur, err := decodeCursor(req.Params.Cursor, pr.TenantID)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	status := ""
	if req.Params.Status != nil {
		status = string(*req.Params.Status)
	}
	out := gen.UnblockPage{Items: []gen.UnblockRequest{}}
	// One snapshot: the page and the count of new ones are shown together.
	err = s.readTenantSnapshot(ctx, pr.TenantID, func(tx store.Tx) error {
		rows, err := tx.UnblockPage(status, cur, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[len(rows)-1]
			c := encodeCursor(pr.TenantID, last.CreatedAt, last.ID)
			out.NextCursor = &c
		}
		for _, r := range rows {
			out.Items = append(out.Items, unblockOut(r))
		}
		out.NewCount, err = tx.UnblockNewCount()
		return err
	})
	return gen.ListUnblockRequests200JSONResponse(out), err
}

func errUnblockState() *httpx.Error { return httpx.New(http.StatusConflict, httpx.CodeUnblockState) }

// PatchUnblockRequest is PATCH /unblock-requests/{id}.
func (s *Server) PatchUnblockRequest(ctx context.Context, req gen.PatchUnblockRequestRequestObject) (gen.PatchUnblockRequestResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	to := string(req.Body.Status)
	var from []string
	switch to {
	case "read":
		from = []string{"new", "read"}
	case "dismissed":
		from = []string{"new", "read", "dismissed"}
	default:
		return nil, httpx.BadRequest()
	}
	var out gen.PatchUnblockRequest200JSONResponse
	err = s.writeTx(ctx, pr.TenantID, func(tx store.Tx) error {
		row, ok, err := tx.UnblockGet(uuid.UUID(req.Id))
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		// A request already in the status asked for is answered as it is; the conditional UPDATE decides the rest, so two
		// answers to one request meet in the statement and not in a read.
		if row.Status != to {
			won, err := tx.UnblockSetStatus(row.ID, to, from)
			if err != nil {
				return err
			}
			if !won.Yes() {
				return errUnblockState()
			}
			row.Status = to
		}
		out = gen.PatchUnblockRequest200JSONResponse(unblockOut(row))
		return nil
	})
	return out, err
}

// AllowUnblockRequest is POST /unblock-requests/{id}:allow: a Bypass rule for the name through the profile guard and the status
// handled, in one transaction, so a rule is never written for a request that stays open and the reverse.
func (s *Server) AllowUnblockRequest(ctx context.Context, req gen.AllowUnblockRequestRequestObject) (gen.AllowUnblockRequestResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	expires := ""
	if req.Body != nil && req.Body.ExpiresIn != nil {
		expires = string(*req.Body.ExpiresIn)
	}
	var out gen.AllowUnblockRequest200JSONResponse
	err = s.writeTx(ctx, pr.TenantID, func(tx store.Tx) error {
		row, ok, err := tx.UnblockGet(uuid.UUID(req.Id))
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if row.Status != "new" && row.Status != "read" {
			return errUnblockState()
		}
		// The profile guard first (its rank is below the request's), then the status.
		rule, err := s.prof.AllowName(tx, row.ProfileID, row.QName, expires)
		if err != nil {
			return err
		}
		won, err := tx.UnblockSetStatus(row.ID, "handled", []string{"new", "read"})
		if err != nil {
			return err
		}
		if !won.Yes() {
			return errUnblockState() // answered by another request since the read; the rule is rolled back with it
		}
		rs, err := s.ruleOut(tx, row.ProfileID, []store.RuleRow{rule})
		if err != nil || len(rs) != 1 {
			return err
		}
		out = gen.AllowUnblockRequest200JSONResponse(rs[0])
		return nil
	})
	return out, err
}
