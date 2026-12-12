package api

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// CreateFeedback is POST /feedback, the "Request Feature and Contact" dialog of the logo menu (docs/specs/p3-endpoints.md 9.2, T-125).
// The day bound of 20 per tenant is the `feedback` class, charged by the pipeline through x-ctrlz-rate-also before this runs.
//
// The two report kinds of P5 8.2 (false_positive on a blocked row, false_negative on a bypassed one) travel here with a `context` that names
// the row. The stored form of the context is at most 4096 bytes (the table says so too, migration 0108); the schema bounds every member, so
// the check below is the handler's own and a context that skipped the validator is refused by its field name and not by a constraint.
func (s *Server) CreateFeedback(ctx context.Context, req gen.CreateFeedbackRequestObject) (gen.CreateFeedbackResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	// The document bounds both fields already; this is the check the handler owns, so a body that reaches it by a path that skipped
	// the validator is still refused with the field name and not by a database constraint.
	kind := string(req.Body.Kind)
	// A textarea sends CR LF from some browsers and a paste can carry a lone CR; the inbox of P7 gets one line break form (p3-D6-r2-10).
	message := strings.ReplaceAll(strings.ReplaceAll(req.Body.Body, "\r\n", "\n"), "\r", "\n")
	var bad []httpx.FieldError
	switch kind {
	case "feature", "contact", "false_positive", "false_negative":
	default:
		bad = append(bad, httpx.FieldError{Name: "/kind", Code: "invalid"})
	}
	var stored *string
	if req.Body.Context != nil {
		raw, err := json.Marshal(req.Body.Context)
		switch {
		case err != nil:
			bad = append(bad, httpx.FieldError{Name: "/context", Code: "invalid"})
		case len(raw) > maxFeedbackContextBytes:
			bad = append(bad, httpx.FieldError{Name: "/context", Code: "too_long"})
		default:
			j := string(raw)
			stored = &j
		}
	}
	switch n := utf8.RuneCountInString(message); {
	case strings.TrimSpace(message) == "":
		bad = append(bad, httpx.FieldError{Name: "/body", Code: "required"})
	case n > 4000:
		bad = append(bad, httpx.FieldError{Name: "/body", Code: "too_long"})
	}
	if len(bad) > 0 {
		return nil, invalidFields(bad)
	}
	if err := s.inTenant(ctx, p.TenantID, func(tx store.Tx) error {
		// endpoint_id and profile_id of the context are row references, and the operator's inbox (P7) opens the row they name: an id
		// that is not this tenant's is refused as an id that does not exist (404), and nothing of it is stored (review P5C-r1-7).
		if c := req.Body.Context; c != nil {
			if c.EndpointId != nil {
				if _, found, err := tx.EndpointGetPlain(uuid.UUID(*c.EndpointId)); err != nil {
					return err
				} else if !found {
					return httpx.NotFound()
				}
			}
			if c.ProfileId != nil {
				if have, err := tx.ProfilesExist([]uuid.UUID{uuid.UUID(*c.ProfileId)}); err != nil {
					return err
				} else if len(have) == 0 {
					return httpx.NotFound()
				}
			}
		}
		return tx.FeedbackInsert(kind, message, stored)
	}); err != nil {
		return nil, err
	}
	return gen.CreateFeedback201Response{}, nil
}

// maxFeedbackContextBytes is the size of the stored context that migration 0108 allows (spec 3.3 item 9): the text of the jsonb value.
const maxFeedbackContextBytes = 4096
