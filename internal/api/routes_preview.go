package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The filter mode preview routes (docs/specs/p5-analytics.md 9.1). The api only asks for the job and reads its state: the work runs on
// the worker, which reads the raw log. Neither route reads ClickHouse or writes a profile, so both are allowed on a locked profile.

// previewWindowMax is the longest window a preview may ask for; the raw retention may be shorter.
const previewWindowMax = 7

// StartFilterPreview is POST /profiles/{id}/filters/{filter_id}/preview.
func (s *Server) StartFilterPreview(ctx context.Context, req gen.StartFilterPreviewRequestObject) (gen.StartFilterPreviewResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	profile, filter, target, window := uuid.UUID(req.Id), req.FilterId, req.Body.TargetMode, req.Body.WindowDays
	var job uuid.UUID
	err = s.inTenant(ctx, p.TenantID, func(tx store.Tx) error {
		if err := s.requireProfile(tx, profile); err != nil {
			return err
		}
		// The version is read before the filters: a write between the two reads makes the job older than its `from`, which ends it
		// `cancelled` (store.PreviewCreate), never a result labelled with a state the profile was not in.
		version, found, err := tx.PreviewProfileVersion(profile)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		cat, err := tx.CatalogFilters([]string{filter})
		if err != nil {
			return err
		}
		if len(cat) != 1 {
			return httpx.NotFound()
		}
		modes := cat[0].Modes
		rows, err := tx.Filters(profile)
		if err != nil {
			return err
		}
		from := previewState(modes, rows, filter)
		var bad []httpx.FieldError
		if !previewTargetOK(modes, from, target) {
			bad = append(bad, httpx.FieldError{Name: "/target_mode", Code: "invalid"})
		}
		days, err := tx.PreviewRetention()
		if err != nil {
			return err
		}
		if window < 1 || window > min(previewWindowMax, days) {
			bad = append(bad, httpx.FieldError{Name: "/window_days", Code: "out_of_range"})
		}
		if len(bad) > 0 {
			return invalidFields(bad)
		}
		full, err := tx.PreviewHasFullEndpoint(profile)
		if err != nil {
			return err
		}
		if !full {
			return httpx.New(409, httpx.CodePreviewUnavailable)
		}
		if job, err = tx.PreviewCreate(profile, filter, from, target, window, version); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return httpx.New(409, httpx.CodeJobRunning)
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.StartFilterPreview202JSONResponse{JobId: job}, nil
}

// previewState names the state a profile has the filter in: `off` for a filter that is off or has no row, `on` for a filter with one mode,
// and the mode otherwise (the default mode, the first, for a row that names none, as SetFilter stores it).
func previewState(modes []string, rows []store.FilterRow, filter string) string {
	for _, r := range rows {
		if r.FilterID != filter || !r.Enabled {
			continue
		}
		switch {
		case len(modes) <= 1:
			return "on"
		case r.Mode != "":
			return r.Mode
		}
		return modes[0]
	}
	return "off"
}

// previewTargetOK says the target is another state of the filter: `off`, `on` (a filter with one mode only), or a mode of a filter
// that has several, and not the state it is in.
func previewTargetOK(modes []string, from, target string) bool {
	if target == from {
		return false
	}
	switch target {
	case "off":
		return true
	case "on":
		return len(modes) <= 1
	}
	return len(modes) > 1 && slices.Contains(modes, target)
}

// GetFilterPreview is GET /profiles/{id}/filters/{filter_id}/preview/{job_id}. A job of another profile or filter, and another
// tenant's, are an id that does not exist.
func (s *Server) GetFilterPreview(ctx context.Context, req gen.GetFilterPreviewRequestObject) (gen.GetFilterPreviewResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.GetFilterPreview200JSONResponse
	err = s.readTenantSnapshot(ctx, p.TenantID, func(tx store.Tx) error {
		j, ok, err := tx.PreviewGet(uuid.UUID(req.JobId))
		if err != nil {
			return err
		}
		if !ok || j.ProfileID != uuid.UUID(req.Id) || j.FilterID != req.FilterId {
			return httpx.NotFound()
		}
		out = gen.GetFilterPreview200JSONResponse{
			Id: j.ID, ProfileId: j.ProfileID, FilterId: j.FilterID, FromMode: j.FromMode, ToMode: j.ToMode, WindowDays: j.WindowDays,
			Status: gen.PreviewJobStatus(j.Status), CreatedAt: j.CreatedAt,
		}
		if j.Error != "" {
			e := j.Error
			out.Error = &e
		}
		if j.Status != store.PreviewDone {
			return nil
		}
		out.Stale = true
		raw, found, err := tx.PreviewResult(j.ID)
		if err != nil || !found {
			return err
		}
		stale, err := previewStale(tx, j)
		if err != nil || stale {
			return err
		}
		var res gen.PreviewResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return err
		}
		out.Result, out.Stale = &res, false
		return nil
	})
	return out, err
}

// previewStale is the rule of 9.2 step 6 for a read: the profile's version differs from the one the run read, or a floor was written
// after the job was asked for. A result that is gone is stale too, and the caller has already found it.
func previewStale(tx store.Tx, j store.PreviewJob) (bool, error) {
	v, found, err := tx.PreviewProfileVersion(j.ProfileID)
	if err != nil || !found || j.ProfileVersion == nil || v != *j.ProfileVersion {
		return true, err
	}
	return tx.PreviewFloorsSince(j.CreatedAt)
}
