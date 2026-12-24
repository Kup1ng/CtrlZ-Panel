package api

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// GetAccountPlan is GET /account/plan (p7-admin-ops 7.4, T-564). It is a route of its own because GET /account/limits is read often and
// needs no counts. Both reads run in one REPEATABLE READ transaction under the tenant's own row level security, so the usage and the limits
// are of one moment and no id of the request reaches a statement: the tenant is the one of the session.
func (s *Server) GetAccountPlan(ctx context.Context, _ gen.GetAccountPlanRequestObject) (gen.GetAccountPlanResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var facts store.AccountPlanFacts
	var usage map[string]store.UsageRow
	err = s.readTenantSnapshot(ctx, p.TenantID, func(tx store.Tx) error {
		var found bool
		var err error
		if facts, found, err = tx.AccountPlan(); err != nil {
			return err
		} else if !found {
			return httpx.NotFound()
		}
		usage, err = tx.AccountUsage()
		return err
	})
	if err != nil {
		return nil, err
	}
	keys, limits, c := store.LimitOrder(), facts.Limits.Array(), facts.Custom
	custom := [12]bool{c.MaxProfiles, c.MaxEndpoints, c.MaxClientsPerEndpoint, c.MaxAuthorizedIPs, c.MaxAPITokens, c.MaxRulesPerRequest,
		c.MaxRulesPerProfile, c.MaxWildcardsPerProfile, c.MaxRealtimeSessions, c.MaxPublishesPerHour, c.MaxIPClaims,
		c.MaxLogRowsPerDay}
	out := gen.AccountPlan{Limits: make([]gen.PlanLimit, 0, len(keys))}
	out.Plan.Name, out.Plan.Description = facts.Name, facts.Description
	for i, k := range keys {
		l := gen.PlanLimit{Key: gen.PlanLimitKey(k), Limit: limits[i], Custom: custom[i]}
		switch k {
		case "max_rules_per_request", "max_publishes_per_hour", "max_log_rows_per_day":
			// No count: a request is not stored, and nothing enforces the publish limit yet (7.3), so a meter would measure nothing. The log
			// rows are counted by the hub for each node and in its memory (P5 5.6); the Activity Log says which days were cut.
		case "max_realtime_sessions":
			// The places this process holds for the tenant (P5 8.3); a stream on another process is not counted here.
			n := s.an.Streams(p.TenantID.String())
			l.Used = &n
		default:
			// A limit with no row (no rule, no manual client yet) is used 0 and has no parent.
			u := usage[k]
			n := u.Used
			l.Used = &n
			if u.Per != "" {
				per := u.Per
				l.Per = &per
			}
		}
		out.Limits = append(out.Limits, l)
	}
	return gen.GetAccountPlan200JSONResponse(out), nil
}
