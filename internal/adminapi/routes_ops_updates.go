package adminapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The update and bundle routes of p6-ops 10.1. Every write here is a row the worker takes (bundle_requests) or a switch, never an action of the
// admin service itself: the admin has no route out and no write to the bundle tree (6.2).

func errConflict(code string) *httpx.Error { return httpx.New(http.StatusConflict, code) }
func errRefused(code string) *httpx.Error  { return httpx.New(http.StatusUnprocessableEntity, code) }
func errNotFound() *httpx.Error            { return httpx.NotFound() }
func isNotFound(err error) bool            { return errors.Is(err, store.ErrNotFound) }

// classKind is the bundle kind a class installs: the same word, except `os`, which holds os_debs bundles. The certificate class has no bundle.
func classKind(class string) string {
	switch class {
	case "os":
		return "os_debs"
	case "certificate":
		return ""
	}
	return class
}

// activatedAtOf is when the active bundle row of a class was activated, the age that the Updates page shows next to the active version (10.2).
func activatedAtOf(live []store.Bundle, class string) *time.Time {
	kind := classKind(class)
	for _, b := range live {
		if kind != "" && b.State == "active" && b.Kind == kind {
			return timePtr(b.ActivatedAt)
		}
	}
	return nil
}

// updatePath is the offline path text of a class (6.1, "Offline path"): what the page tells the admin to do when the class cannot fetch.
func updatePath(class string) gen.UpdateRowPath {
	switch class {
	case "filters", "services", "geoip":
		return gen.UpdateRowPathSourceFiles
	case "dnsroot":
		return gen.UpdateRowPathRootZone
	case "panel", "os":
		return gen.UpdateRowPathServerBundle
	case "certificate":
		return gen.UpdateRowPathCertificateUpload
	}
	return gen.UpdateRowPathBundle
}

// rollbackNews is what the pages say of the newest rollback of a kind (6.2 item 5).
type rollbackNews struct {
	running bool   // asked, and not yet answered by the importer
	failed  string // the code of one that did not go back
}

// rollbacks says, by kind, what became of the newest rollback of a kind. The route that asked answered 202 before the worker ran, and the answer
// does not go into the class's row: last_error holds the state of the class, which a rollback that did not go back does not change. A request
// that waits or runs is `running` and never a failure; one whose worker stopped in the middle is answered `import_failed` by the next one.
//
// A failure is dropped once content of the kind has gone into use after the request was taken: for geoip the publish by which the hourly repair
// brings a rolled-back month to the nodes, or a later month (a signing again keeps the time of the content it signs, so it drops nothing);
// for filters a restore of the pair released since (the one whose worker stopped before it wrote the answer, or one the admin asks of the
// catalogue page), also when a later build has replaced it. A daily build, a restore of one source and the restore the worker owes after a
// refused build may all still hold the revisions that were to go, so they drop nothing.
func rollbacks(g opsTx, live []store.Bundle) (map[string]rollbackNews, error) {
	asked, err := g.BundleRollbacksNewest()
	if err != nil {
		return nil, err
	}
	out := map[string]rollbackNews{}
	for _, req := range asked {
		if !kindRollsBack(req.Kind) {
			continue
		}
		if req.DoneAt == nil || req.ResultCode == store.RollbackRunning {
			out[req.Kind] = rollbackNews{running: true}
			continue
		}
		if req.ResultCode == "" || req.ResultCode == "ok" {
			continue
		}
		since := func(at *time.Time) bool { return at != nil && at.After(*req.DoneAt) }
		if slices.ContainsFunc(live, func(b store.Bundle) bool { return b.Kind == req.Kind && b.State == "active" && since(b.ActivatedAt) }) {
			continue
		}
		if req.Kind == "filters" {
			restored, err := g.CatalogPairRestoredSince(*req.DoneAt)
			if err != nil {
				return nil, err
			}
			if restored {
				continue
			}
		}
		out[req.Kind] = rollbackNews{failed: req.ResultCode}
	}
	return out, nil
}

// classRow is a class as GET /updates and PUT /updates/{class} answer it, with what the other tables say of it.
func classRow(c store.UpdateClass, live []store.Bundle, rolledBack map[string]rollbackNews) gen.UpdateRow {
	r := updateRow(c)
	r.ActivatedAt = activatedAtOf(live, c.Class)
	news := rolledBack[classKind(c.Class)]
	if news.running {
		r.RollbackRunning = ptr(true)
	}
	if news.failed != "" {
		r.RollbackError = ptr(news.failed)
	}
	return r
}

func updateRow(c store.UpdateClass) gen.UpdateRow {
	r := gen.UpdateRow{
		Class: gen.UpdateClassName(c.Class), State: gen.UpdateRowState(c.State), Enabled: c.Enabled, Online: c.Online,
		Path: updatePath(c.Class), Failures: c.Failures, ActiveVersion: c.ActiveVersion,
		LastTryAt: timePtr(c.LastTryAt), LastOkAt: timePtr(c.LastOKAt), NextTryAt: timePtr(c.NextTryAt),
	}
	if c.AvailableVersion != "" {
		r.AvailableVersion = ptr(c.AvailableVersion)
	}
	if c.LastError != "" {
		r.LastError = ptr(c.LastError)
	}
	// A held result keeps its reason in available_note (6.6): an importer held the version back and CAT's page decides.
	if c.LastError == "held" && c.AvailableNote != "" {
		r.HeldReason = ptr(c.AvailableNote)
	}
	return r
}

// ListUpdates is GET /updates: the ten classes with their state and the path text of 6.1.
func (s *Server) ListUpdates(ctx context.Context, _ gen.ListUpdatesRequestObject) (gen.ListUpdatesResponseObject, error) {
	out := gen.UpdatesView{Items: []gen.UpdateRow{}}
	err := s.opsRead(ctx, func(g opsTx) error {
		rows, err := g.UpdateStatusAll()
		if err != nil {
			return err
		}
		live, err := g.BundlesLive()
		if err != nil {
			return err
		}
		rolledBack, err := rollbacks(g, live)
		if err != nil {
			return err
		}
		for _, c := range rows {
			out.Items = append(out.Items, classRow(c, live, rolledBack))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListUpdates200JSONResponse(out), nil
}

// SetUpdateEnabled is PUT /updates/{class}. The certificate class has one switch, acme_settings.enabled, so this route does not move it
// (class_fixed). A request that repeats the stored switch writes no audit row, as the other settings routes do.
func (s *Server) SetUpdateEnabled(ctx context.Context, req gen.SetUpdateEnabledRequestObject) (gen.SetUpdateEnabledResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	class, ok := audit.ParseUpdateClass(string(req.Class))
	if !ok {
		return nil, errNotFound()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.UpdateRow
	err = s.ops(ctx, func(g opsTx) error {
		if class == audit.ClassCertificate {
			return errConflict(httpx.CodeClassFixed)
		}
		rows, err := g.UpdateStatusAll()
		if err != nil {
			return err
		}
		var cur *store.UpdateClass
		for i := range rows {
			if rows[i].Class == string(class) {
				cur = &rows[i]
			}
		}
		if cur == nil {
			return errNotFound()
		}
		if cur.Enabled != req.Body.Enabled {
			if ok, err := g.UpdateStatusEnable(string(class), req.Body.Enabled); err != nil || !ok {
				return orNotFound(err, ok)
			}
			cur.Enabled = req.Body.Enabled
			if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.UpdateClassChange{Class: class, Enabled: req.Body.Enabled}); err != nil {
				return err
			}
		}
		live, err := g.BundlesLive()
		if err != nil {
			return err
		}
		rolledBack, err := rollbacks(g, live)
		if err != nil {
			return err
		}
		out = classRow(*cur, live, rolledBack)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.SetUpdateEnabled200JSONResponse(out), nil
}

// orNotFound turns a write that matched no row into 404, and passes an error on.
func orNotFound(err error, ok bool) error {
	if err != nil {
		return err
	}
	if !ok {
		return errNotFound()
	}
	return nil
}

// FetchUpdate is POST /updates/{class}:fetch: a `fetch` row the worker takes. A class that cannot fetch (a binary class with no release mirror,
// shown offline-only, and always the certificate class, whose way is :issue) answers class_offline_only.
func (s *Server) FetchUpdate(ctx context.Context, req gen.FetchUpdateRequestObject) (gen.FetchUpdateResponseObject, error) {
	class, ok := audit.ParseUpdateClass(string(req.Class))
	if !ok {
		return nil, errNotFound()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var id uuid.UUID
	err = s.ops(ctx, func(g opsTx) error {
		if class == audit.ClassCertificate {
			return errConflict(httpx.CodeClassOfflineOnly)
		}
		rows, err := g.UpdateStatusAll()
		if err != nil {
			return err
		}
		found, online, enabled := false, false, false
		for _, c := range rows {
			if c.Class == string(class) {
				found, online, enabled = true, c.Online, c.Enabled
			}
		}
		if !found {
			return errNotFound()
		}
		if !online {
			return errConflict(httpx.CodeClassOfflineOnly)
		}
		if id, err = g.BundleRequestCreate(store.BundleRequest{Action: "fetch", Class: string(class), CreatedBy: p.AdminID}); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.UpdateClassChange{Class: class, Enabled: enabled, Fetch: true})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.FetchUpdate202JSONResponse(gen.BundleRequestAccepted{Id: id}), nil
}

func bundleRow(b store.Bundle) gen.BundleRow {
	r := gen.BundleRow{
		Id: b.ID, Kind: gen.BundleKind(b.Kind), Version: b.Version, State: gen.BundleRowState(b.State), Origin: gen.BundleRowOrigin(b.Origin),
		Signer: gen.BundleRowSigner(b.Signer), MinVersion: b.MinVersion, BuiltAt: timePtr(b.BuiltAt), ExpiresAt: timePtr(b.ExpiresAt), ActivatedAt: timePtr(b.ActivatedAt),
	}
	if b.SizeBytes != nil {
		r.SizeBytes = *b.SizeBytes
	}
	if b.Tag != "" {
		r.Tag = ptr(b.Tag)
	}
	if b.ErrorCode != "" {
		r.ErrorCode = ptr(b.ErrorCode)
	}
	return r
}

// ListBundles is GET /bundles: newest first, optionally of one kind.
func (s *Server) ListBundles(ctx context.Context, req gen.ListBundlesRequestObject) (gen.ListBundlesResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	kind := ""
	if req.Params.Kind != nil {
		kind = string(*req.Params.Kind)
	}
	out := gen.BundlePage{Items: []gen.BundleRow{}}
	err = s.opsRead(ctx, func(g opsTx) error {
		rows, err := g.BundlesPage(kind, before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		for _, b := range rows {
			out.Items = append(out.Items, bundleRow(b))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListBundles200JSONResponse(out), nil
}

// kindRollsBack says which kinds have a rollback of their own (6.1, "Rollback"): filters and geoip, whose importer goes back by itself. The
// services rows keep a previous version too, but only a person returns its sources, one at a time in the catalogue (p6-catalog 6.5), so a
// request here would be taken and change nothing. The binary kinds roll back by their own paths (a bundle with the previous content under a
// new version, the node's file slot).
func kindRollsBack(kind string) bool {
	return kind == "filters" || kind == "geoip"
}

// kindIsData says whether a kind is one of the data kinds, which their importer activates (6.2 item 5).
func kindIsData(kind string) bool {
	return kind == "filters" || kind == "services" || kind == "geoip" || kind == "dnsroot"
}

// activeOf finds the active row among the versions of a kind, and the newest previous one.
func activeOf(rows []store.Bundle) (active, previous *store.Bundle) {
	for i := range rows {
		switch rows[i].State {
		case "active":
			if active == nil {
				active = &rows[i]
			}
		case "previous":
			if previous == nil {
				previous = &rows[i]
			}
		}
	}
	return active, previous
}

// ActivateBundle is POST /bundles/{id}:activate. Only a staged row can be activated, and never below the active row's min_version (a version
// floor the importer set, so a downgrade is a decision of the signers and not of one click).
func (s *Server) ActivateBundle(ctx context.Context, req gen.ActivateBundleRequestObject) (gen.ActivateBundleResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var id uuid.UUID
	err = s.ops(ctx, func(g opsTx) error {
		b, err := g.BundleByID(req.Id)
		if err != nil {
			return err
		}
		kind, ok := audit.ParseBundleKind(b.Kind)
		// A data kind is activated by its importer when it is staged, and held ones by CAT's approval (6.2 item 5); the worker has nothing to do for
		// :activate on one, so the route says so and does not queue a request that can only end in kind_refused with no one to read it.
		if !ok || kindIsData(b.Kind) {
			return errRefused(httpx.CodeKindRefused)
		}
		if b.State != "staged" {
			return errConflict(httpx.CodeBundleState)
		}
		rows, err := g.BundlesOfKind(b.Kind, 64)
		if err != nil {
			return err
		}
		if active, _ := activeOf(rows); active != nil && active.MinVersion != nil && b.Version < *active.MinVersion {
			return errConflict(httpx.CodeBelowMinVersion)
		}
		if id, err = g.BundleRequestCreate(store.BundleRequest{Action: "activate", Kind: b.Kind, Version: b.Version, CreatedBy: p.AdminID}); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.BundleActivate{Bundle: b.ID, Kind: kind, Version: b.Version})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ActivateBundle202JSONResponse(gen.BundleRequestAccepted{Id: id}), nil
}

// RollbackBundle is POST /bundles/{id}:rollback. {id} is the active row of a kind that rolls back; the request goes back to the newest
// previous row, which must not be below the active row's min_version. One rollback of a kind waits or runs at a time (rollback_open).
func (s *Server) RollbackBundle(ctx context.Context, req gen.RollbackBundleRequestObject) (gen.RollbackBundleResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var id uuid.UUID
	err = s.ops(ctx, func(g opsTx) error {
		b, err := g.BundleByID(req.Id)
		if err != nil {
			return err
		}
		kind, ok := audit.ParseBundleKind(b.Kind)
		if !ok || !kindRollsBack(b.Kind) {
			return errRefused(httpx.CodeKindRefused)
		}
		if b.State != "active" {
			return errConflict(httpx.CodeBundleState)
		}
		onlyOne := func(own int) error {
			n, err := g.BundleRollbacksPending(b.Kind)
			if err == nil && n > own {
				err = errConflict(httpx.CodeRollbackOpen)
			}
			return err
		}
		if err := onlyOne(0); err != nil {
			return err
		}
		rows, err := g.BundlesOfKind(b.Kind, 64)
		if err != nil {
			return err
		}
		_, prev := activeOf(rows)
		if prev == nil {
			return errConflict(httpx.CodeBundleState)
		}
		if b.MinVersion != nil && prev.Version < *b.MinVersion {
			return errConflict(httpx.CodeBelowMinVersion)
		}
		if id, err = g.BundleRequestCreate(store.BundleRequest{Action: "rollback", Kind: b.Kind, Version: prev.Version, CreatedBy: p.AdminID}); err != nil {
			return err
		}
		if _, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.BundleRollback{Bundle: b.ID, Kind: kind, Version: prev.Version}); err != nil {
			return err
		}
		// Asked again with its own row in: the audit append holds the chain's lock to the commit, so of two requests made at the same moment
		// the second reads the first's row here, and its whole transaction is undone.
		return onlyOne(1)
	})
	if err != nil {
		return nil, err
	}
	return gen.RollbackBundle202JSONResponse(gen.BundleRequestAccepted{Id: id}), nil
}
