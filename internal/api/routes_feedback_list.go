package api

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ListFeedback is GET /feedback (p7-admin-ops 8.2): the tenant's own messages, newest first, with their state and the answer, for the support page.
// The read is one WithTenant transaction, so the rows are the tenant's by tenant_isolation and by the predicate of the statement; there is no
// admin or other tenant field to leave out because the statement selects none. The context is not returned: the tenant knows what it sent, and
// the page has no use for it.
func (s *Server) ListFeedback(ctx context.Context, req gen.ListFeedbackRequestObject) (gen.ListFeedbackResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	cur, err := decodeCursor(req.Params.Cursor, p.TenantID)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.FeedbackPage{Items: []gen.FeedbackItem{}}
	err = s.readTenant(ctx, p.TenantID, func(tx store.Tx) error {
		rows, err := tx.FeedbackOwnPage(cur, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			last := rows[len(rows)-1]
			c := encodeCursor(p.TenantID, last.CreatedAt, last.ID)
			out.NextCursor = &c
		}
		for _, f := range rows {
			out.Items = append(out.Items, gen.FeedbackItem{
				Id: f.ID, Kind: gen.FeedbackItemKind(f.Kind), Status: gen.FeedbackItemStatus(f.Status), Body: f.Body,
				AdminReply: f.AdminReply, RepliedAt: f.RepliedAt, CreatedAt: f.CreatedAt.UTC(), UpdatedAt: f.UpdatedAt.UTC(),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListFeedback200JSONResponse(out), nil
}
