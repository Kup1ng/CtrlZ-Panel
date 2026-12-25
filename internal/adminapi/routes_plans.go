package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Package B4: plans and caps (docs/specs/p7-admin-ops.md 7, T-563, T-336). Every mutation is admin-fresh by the document, writes one audit
// row in its own transaction, and the two that act on one account also write the row of tenant_admin_events with the reason and the note.

// JobPlanChange is the admin job that pages the tenants of a plan and marks each for compilation (7.2). Its kind is in the CHECK of
// admin_jobs.kind since migration 0139, and the worker's handler is internal/worker/adminjobs.KindPlanChange.
const jobPlanChange = "plan_change"

// planJobParams is the params of a plan_change job: the plans whose tenants still have to be marked. A job that supersedes an unfinished one
// carries its plans too, because at most one job of a kind is active (admin_jobs_one_active_uq) and the older one's work must not be lost.
type planJobParams struct {
	Plans []uuid.UUID `json:"plans"`
}

// mergePlanJob returns the params of the job that replaces the unfinished ones: the plan just changed and every plan the ended jobs still
// owed, once each, in id order so the same set always makes the same text.
func mergePlanJob(plan uuid.UUID, ended [][]byte) ([]byte, error) {
	set := map[uuid.UUID]bool{plan: true}
	for _, raw := range ended {
		var p planJobParams
		if err := json.Unmarshal(raw, &p); err != nil {
			// A job that was not ours (it cannot be: the kind is) or a damaged one owes nothing we can read; the plan of this change still goes.
			continue
		}
		for _, id := range p.Plans {
			set[id] = true
		}
	}
	plans := make([]uuid.UUID, 0, len(set))
	for id := range set {
		plans = append(plans, id)
	}
	slices.SortFunc(plans, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return json.Marshal(planJobParams{Plans: plans})
}

// queuePlanChange supersedes the unfinished plan_change job and queues one that covers it and this plan. It must be the first statement of
// the transaction: admin_jobs ranks before every other table the route writes (internal/lockrank), and a worker still walking the old job
// holds its row FOR SHARE.
func queuePlanChange(g store.GlobalTx, plan, admin uuid.UUID) error {
	ended, err := g.AdminJobsSupersedeParams(jobPlanChange)
	if err != nil {
		return err
	}
	params, err := mergePlanJob(plan, ended)
	if err != nil {
		return err
	}
	if _, err = g.AdminJobInsert(jobPlanChange, params, admin); errors.Is(err, store.ErrConflict) {
		// The supersede above cannot see a plan_change job another edit has inserted and not yet committed, so this insert waits on
		// admin_jobs_one_active_uq and loses when that edit commits. The only unique key of the insert is that index, so the conflict is a lost
		// race and not a fault of the request: the caller repeats it (503), and the repeat supersedes the committed job (P7B4-r2-1).
		return store.ErrRetry
	}
	return err
}

func planOut(r store.PlanRow) gen.Plan {
	created, updated := r.CreatedAt.UTC(), r.UpdatedAt.UTC()
	l := r.Limits
	return gen.Plan{
		Id: openapi_types.UUID(r.ID), Name: r.Name, Description: r.Description, IsDefault: r.IsDefault, Tenants: r.Tenants,
		MaxProfiles: l.MaxProfiles, MaxEndpoints: l.MaxEndpoints, MaxClientsPerEndpoint: l.MaxClientsPerEndpoint, MaxAuthorizedIps: l.MaxAuthorizedIPs,
		MaxApiTokens: l.MaxAPITokens, MaxRulesPerRequest: l.MaxRulesPerRequest, MaxRulesPerProfile: l.MaxRulesPerProfile,
		MaxWildcardsPerProfile: l.MaxWildcardsPerProfile, MaxRealtimeSessions: l.MaxRealtimeSessions, MaxPublishesPerHour: l.MaxPublishesPerHour,
		MaxIpClaims: l.MaxIPClaims, MaxLogRowsPerDay: l.MaxLogRowsPerDay, CreatedAt: &created, UpdatedAt: &updated,
	}
}

func planWriteIn(b gen.PlanWrite) store.PlanWriteIn {
	return store.PlanWriteIn{Name: b.Name, Description: b.Description, Limits: store.Limits{
		MaxProfiles: b.MaxProfiles, MaxEndpoints: b.MaxEndpoints, MaxClientsPerEndpoint: b.MaxClientsPerEndpoint, MaxAuthorizedIPs: b.MaxAuthorizedIps,
		MaxAPITokens: b.MaxApiTokens, MaxRulesPerRequest: b.MaxRulesPerRequest, MaxRulesPerProfile: b.MaxRulesPerProfile,
		MaxWildcardsPerProfile: b.MaxWildcardsPerProfile, MaxRealtimeSessions: b.MaxRealtimeSessions, MaxPublishesPerHour: b.MaxPublishesPerHour,
		MaxIPClaims: b.MaxIpClaims, MaxLogRowsPerDay: b.MaxLogRowsPerDay,
	}}
}

// limitFieldsChanged names the limits that differ, in the order a page shows them.
func limitFieldsChanged(a, b store.Limits) []audit.PlanField {
	var out []audit.PlanField
	add := func(changed bool, f audit.PlanField) {
		if changed {
			out = append(out, f)
		}
	}
	add(a.MaxProfiles != b.MaxProfiles, audit.PlanFieldProfiles)
	add(a.MaxEndpoints != b.MaxEndpoints, audit.PlanFieldEndpoints)
	add(a.MaxClientsPerEndpoint != b.MaxClientsPerEndpoint, audit.PlanFieldClientsPerEndpoint)
	add(a.MaxAuthorizedIPs != b.MaxAuthorizedIPs, audit.PlanFieldAuthorizedIPs)
	add(a.MaxAPITokens != b.MaxAPITokens, audit.PlanFieldAPITokens)
	add(a.MaxRulesPerRequest != b.MaxRulesPerRequest, audit.PlanFieldRulesPerRequest)
	add(a.MaxRulesPerProfile != b.MaxRulesPerProfile, audit.PlanFieldRulesPerProfile)
	add(a.MaxWildcardsPerProfile != b.MaxWildcardsPerProfile, audit.PlanFieldWildcardsPerProfile)
	add(a.MaxRealtimeSessions != b.MaxRealtimeSessions, audit.PlanFieldRealtimeSessions)
	add(a.MaxPublishesPerHour != b.MaxPublishesPerHour, audit.PlanFieldPublishesPerHour)
	add(a.MaxIPClaims != b.MaxIPClaims, audit.PlanFieldIPClaims)
	add(a.MaxLogRowsPerDay != b.MaxLogRowsPerDay, audit.PlanFieldLogRowsPerDay)
	return out
}

// ListPlans is GET /plans. At most fifty plans exist, so there is no cursor.
func (s *Server) ListPlans(ctx context.Context, _ gen.ListPlansRequestObject) (gen.ListPlansResponseObject, error) {
	out := gen.PlanList{Items: []gen.Plan{}}
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.Plans()
		if err != nil {
			return err
		}
		for _, r := range rows {
			out.Items = append(out.Items, planOut(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListPlans200JSONResponse(out), nil
}

// CreatePlan is POST /plans (7.1). The new plan is never the default: the default moves only through :make-default.
func (s *Server) CreatePlan(ctx context.Context, req gen.CreatePlanRequestObject) (gen.CreatePlanResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	in := planWriteIn(*req.Body)
	var out store.PlanRow
	err = s.global(ctx, func(g store.GlobalTx) error {
		id, w, err := g.PlanInsert(in)
		if err != nil {
			return err
		}
		if !w.Yes() {
			return httpx.New(http.StatusConflict, httpx.CodePlanLimit)
		}
		l := in.Limits
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.PlanCreate{
			Plan: id, MaxProfiles: l.MaxProfiles, MaxEndpoints: l.MaxEndpoints, MaxClientsPerEndpoint: l.MaxClientsPerEndpoint,
			MaxAuthorizedIPs: l.MaxAuthorizedIPs, MaxAPITokens: l.MaxAPITokens, MaxRulesPerRequest: l.MaxRulesPerRequest,
			MaxRulesPerProfile: l.MaxRulesPerProfile, MaxWildcardsPerProfile: l.MaxWildcardsPerProfile, MaxRealtimeSessions: l.MaxRealtimeSessions,
			MaxPublishesPerHour: l.MaxPublishesPerHour, MaxIPClaims: l.MaxIPClaims, MaxLogRowsPerDay: l.MaxLogRowsPerDay,
		}); err != nil {
			return err
		}
		var found bool
		if out, found, err = g.PlanLock(id); err != nil || !found {
			return errors.Join(err, errNotFoundIf(!found))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.CreatePlan201JSONResponse(planOut(out)), nil
}

// errNotFoundIf is the 404 when a row that must be there is not, so a missing row is never taken for success.
func errNotFoundIf(missing bool) error {
	if missing {
		return httpx.NotFound()
	}
	return nil
}

// UpdatePlan is PUT /plans/{id} (7.1): the whole row. When the plan's max_clients_per_endpoint moves it queues the plan_change job, whose
// tenants are marked so that the compiled client cap follows the plan (7.2). A tenant's effective cap is its own value or else the plan's, so
// an edit that leaves this one limit alone cannot change any tenant's cap, override or not, and queues nothing: a rename or another limit
// must not walk and recompile every account of the plan (P7B4-r1-1).
func (s *Server) UpdatePlan(ctx context.Context, req gen.UpdatePlanRequestObject) (gen.UpdatePlanResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id := uuid.UUID(req.Id)
	in := planWriteIn(*req.Body)
	var out store.PlanRow
	err = s.global(ctx, func(g store.GlobalTx) error {
		// The job first (admin_jobs ranks before plans), so whether the cap moves is read before the row is locked.
		committed, found, err := g.PlanClientCap(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		moves := committed != in.Limits.MaxClientsPerEndpoint
		if moves {
			if err := queuePlanChange(g, id, p.AdminID); err != nil {
				return err
			}
		}
		before, found, err := g.PlanLock(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if !moves && before.Limits.MaxClientsPerEndpoint != in.Limits.MaxClientsPerEndpoint {
			// Another edit committed between the read and the lock and moved the cap, so this one moves it back or on and needs the job, which
			// can no longer be queued in rank order. The request is answered as a lost race and the caller repeats it.
			return store.ErrRetry
		}
		if ok, err := g.PlanUpdate(id, in); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		var fields []audit.PlanField
		if before.Name != in.Name {
			fields = append(fields, audit.PlanFieldName)
		}
		if before.Description != in.Description {
			fields = append(fields, audit.PlanFieldDescription)
		}
		fields = append(fields, limitFieldsChanged(before.Limits, in.Limits)...)
		l := in.Limits
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.PlanUpdate{
			Plan: id, Fields: nonNilFields(fields), MaxProfiles: l.MaxProfiles, MaxEndpoints: l.MaxEndpoints, MaxClientsPerEndpoint: l.MaxClientsPerEndpoint,
			MaxAuthorizedIPs: l.MaxAuthorizedIPs, MaxAPITokens: l.MaxAPITokens, MaxRulesPerRequest: l.MaxRulesPerRequest,
			MaxRulesPerProfile: l.MaxRulesPerProfile, MaxWildcardsPerProfile: l.MaxWildcardsPerProfile, MaxRealtimeSessions: l.MaxRealtimeSessions,
			MaxPublishesPerHour: l.MaxPublishesPerHour, MaxIPClaims: l.MaxIPClaims, MaxLogRowsPerDay: l.MaxLogRowsPerDay,
		}); err != nil {
			return err
		}
		out, found, err = g.PlanLock(id)
		if err != nil || !found {
			return errors.Join(err, errNotFoundIf(!found))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.UpdatePlan200JSONResponse(planOut(out)), nil
}

// nonNilFields keeps an empty list a list ([]), not a null, in the audit row.
func nonNilFields(f []audit.PlanField) []audit.PlanField {
	if f == nil {
		return []audit.PlanField{}
	}
	return f
}

// DeletePlan is DELETE /plans/{id} (7.1). The default plan is refused by name; a plan a tenant holds is refused by the restricting key.
func (s *Server) DeletePlan(ctx context.Context, req gen.DeletePlanRequestObject) (gen.DeletePlanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id := uuid.UUID(req.Id)
	err = s.global(ctx, func(g store.GlobalTx) error {
		row, found, err := g.PlanLock(id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if row.IsDefault {
			return httpx.New(http.StatusConflict, httpx.CodePlanDefault)
		}
		if row.Tenants > 0 {
			return httpx.New(http.StatusConflict, httpx.CodePlanInUse)
		}
		deleted, err := g.PlanDelete(id)
		if errors.Is(err, store.ErrConstraint) {
			// A tenant joined the plan between the count and the delete: the foreign key says what the count could not.
			return httpx.New(http.StatusConflict, httpx.CodePlanInUse)
		}
		if err != nil {
			return err
		}
		if !deleted {
			return httpx.NotFound()
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.PlanDelete{Plan: id})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.DeletePlan204Response{}, nil
}

// MakeDefaultPlan is POST /plans/{id}:make-default (7.1). A new default changes no existing tenant, so no job is queued.
func (s *Server) MakeDefaultPlan(ctx context.Context, req gen.MakeDefaultPlanRequestObject) (gen.MakeDefaultPlanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	id := uuid.UUID(req.Id)
	var out store.PlanRow
	err = s.global(ctx, func(g store.GlobalTx) error {
		// PlanMakeDefault locks the plan and the old default itself, in key order (P7B4-r1-6).
		// Of two calls at once for different plans the second meets plans_one_default and is 409 conflict (ErrConflict).
		previous, ok, err := g.PlanMakeDefault(id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.PlanDefault{Plan: id, Previous: previous}); err != nil {
			return err
		}
		var found bool
		out, found, err = g.PlanLock(id)
		if err != nil || !found {
			return errors.Join(err, errNotFoundIf(!found))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.MakeDefaultPlan200JSONResponse(planOut(out)), nil
}
