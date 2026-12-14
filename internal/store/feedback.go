package store

// A message from a tenant to us (docs/specs/p3-endpoints.md 9.2, T-125). The table is insert-only for the tenant role (grants.yaml:
// feedback_items); the admin console reads it and answers in P7. One row is one request, and the day bound of 20 per tenant is
// the rate class `feedback` that the pipeline charges, not a cap here. The table allows four kinds: feature and contact from the logo
// menu, and false_positive and false_negative, the reports of the Activity Log and the statistics pages (P5 8.2), which carry a context.

// $4 is the context as the text of a JSON object, or NULL for a message with none (the column then takes its default, an empty object).
// The cast goes through text so the driver sends a string and the server parses it: the table holds at most 4096 bytes of it.
const qFeedbackInsert = `INSERT INTO ctrlz.feedback_items (tenant_id, kind, body, context) VALUES ($1, $2, $3, COALESCE($4::text::jsonb, '{}'::jsonb))`

// FeedbackInsert adds one message of the tenant. kind, body and context are checked by the table as well (the closed kind list, 4000
// characters and 4096 bytes), so a caller that skipped its own check meets a constraint error and not a stored row. context is nil for
// a message without one.
func (t Tx) FeedbackInsert(kind, body string, context *string) error {
	if _, err := t.tx.Exec(t.ctx, qFeedbackInsert, t.tenant, kind, body, context); err != nil {
		return sanitize(err)
	}
	return nil
}
