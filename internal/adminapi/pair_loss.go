package adminapi

import (
	"context"
	"net/http"
	"slices"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A change of the global pair can take locations from every profile of every account: a location is shared only when both nodes of
// the pair have exits for it, and a node that has just joined may have none (p4b-proxy 13.1, finding T404-loc-1). The routes that
// can change what the global pair shares refuse such a change until the admin has named every location it takes away, and judge it
// in the transaction that makes the change.

// holdSharedLocations is the first statement of every route that changes a pair, the global pair or the address of a paired node.
// It ends the unfinished pair jobs, as supersedePairJobs does, and queues the new locations_changed job at once and not after the
// write: the unique index of active jobs then holds back every config route that would change availability (they all queue the same
// job first) until this transaction ends, so the locations read below cannot move under the judgement. All those routes must use it:
// the uncommitted unique key is a lock, and a route that took node_pairs_lock first and queued the job last would deadlock with one
// that queued it first.
func holdSharedLocations(g store.GlobalTx, admin uuid.UUID) error {
	if err := supersedePairJobs(g); err != nil {
		return err
	}
	_, err := g.AdminJobInsert(jobLocationsChanged, nil, admin)
	return err
}

// without is the members of a that are not in b.
func without(a, b []uuid.UUID) []uuid.UUID {
	var out []uuid.UUID
	for _, id := range a {
		if !slices.Contains(b, id) {
			out = append(out, id)
		}
	}
	return out
}

// judgeSharedLoss compares what the global pair shared before the change with what it shares now that the change is written, and
// refuses a loss the admin has not named. It asks for every lost location and not only for a yes: a loss that grew after the page
// showed it is refused again, and one that shrank goes through. It returns how many were taken, for the audit row.
func judgeSharedLoss(g store.GlobalTx, before []uuid.UUID, confirmed *gen.LostLocationIds) (lost int, err error) {
	after, err := g.GlobalPairShared()
	if err != nil {
		return 0, err
	}
	gone := without(before, after)
	if len(gone) == 0 {
		return 0, nil
	}
	var named []uuid.UUID
	if confirmed != nil {
		named = *confirmed
	}
	if len(without(gone, named)) > 0 {
		return 0, httpx.New(http.StatusConflict, httpx.CodeLocationsLost)
	}
	return len(gone), nil
}

// GetGlobalPairImpact is GET /settings/global-pair/impact: what the page shows before it asks for the confirmation. It is a reading
// of this moment; the write judges again under its own locks.
func (s *Server) GetGlobalPairImpact(ctx context.Context, req gen.GetGlobalPairImpactRequestObject) (gen.GetGlobalPairImpactResponseObject, error) {
	primary, fallback := req.Params.PrimaryNodeId, req.Params.FallbackNodeId
	if primary == fallback {
		return nil, errValidation("fallback_node_id", "same_node")
	}
	out := gen.GlobalPairImpact{Locations: []gen.XrayLocation{}}
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		m, err := membership(g)
		if err != nil {
			return err
		}
		for _, f := range []struct {
			field string
			id    uuid.UUID
		}{{"primary_node_id", primary}, {"fallback_node_id", fallback}} {
			if !slices.ContainsFunc(m.Nodes, func(n store.MemberNode) bool { return n.ID == f.id }) {
				return errValidation(f.field, "unknown_node")
			}
		}
		before, err := g.GlobalPairShared()
		if err != nil {
			return err
		}
		after, err := g.NodesShared(primary, fallback)
		if err != nil {
			return err
		}
		gone := without(before, after)
		if len(gone) == 0 {
			return nil
		}
		all, err := g.LocationsAll()
		if err != nil {
			return err
		}
		for _, l := range all {
			if slices.Contains(gone, l.ID) {
				out.Locations = append(out.Locations, locationView(l))
			}
		}
		out.Profiles, out.Accounts, err = g.LocationLossUse(gone, len(after) == 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetGlobalPairImpact200JSONResponse(out), nil
}
