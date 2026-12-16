package adminapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The rules of package B5 (p7-admin-ops 8) that need no database, in one file so each can be tested on its own and read without the handlers.

const (
	// maxLiveAnnouncements is the most announcements that may be live or scheduled at once (D31, 8.1).
	maxLiveAnnouncements = 20
	// announcementAhead is how far ahead a start may be set (8.1: one year).
	announcementYears = 1
	// startSlack is how far in the past a start may be and still count as "now". A page that offers "start now" sends the time of the click, and
	// the request reaches us a moment later, so a start of exactly the present is always a little late.
	startSlack = 10 * time.Minute
	// maintenanceMaxAhead is the longest a banner may run (D31, 8.3). A banner saved on with no end gets exactly this, so no banner outlives it.
	maintenanceMaxAhead = 7 * 24 * time.Hour
)

func errFields(fs ...httpx.FieldError) *httpx.Error {
	return httpx.New(http.StatusUnprocessableEntity, httpx.CodeValidationFailed).WithFields(fs...)
}

// announcementShape judges the parts of an announcement that decide who gets it and when, which the document's schema cannot: the plan and the
// tenant go with their audience and with no other, the start is from now to a year ahead, and the end is after the start and not already past.
// The texts are bounded by the schema (1 to 120 and 1 to 2,000 characters, no control character) and are stored as plain text: nothing here
// parses them.
func announcementShape(audience string, plan, tenant *uuid.UUID, starts time.Time, ends *time.Time, now time.Time) []httpx.FieldError {
	var bad []httpx.FieldError
	switch audience {
	case "all":
		if plan != nil {
			bad = append(bad, httpx.FieldError{Name: "plan_id", Code: "not_applicable"})
		}
		if tenant != nil {
			bad = append(bad, httpx.FieldError{Name: "tenant_id", Code: "not_applicable"})
		}
	case "plan":
		if plan == nil {
			bad = append(bad, httpx.FieldError{Name: "plan_id", Code: "required"})
		}
		if tenant != nil {
			bad = append(bad, httpx.FieldError{Name: "tenant_id", Code: "not_applicable"})
		}
	case "tenant":
		if tenant == nil {
			bad = append(bad, httpx.FieldError{Name: "tenant_id", Code: "required"})
		}
		if plan != nil {
			bad = append(bad, httpx.FieldError{Name: "plan_id", Code: "not_applicable"})
		}
	default:
		bad = append(bad, httpx.FieldError{Name: "audience", Code: "invalid"})
	}
	if starts.Before(now.Add(-startSlack)) {
		bad = append(bad, httpx.FieldError{Name: "starts_at", Code: "in_the_past"})
	}
	if starts.After(now.AddDate(announcementYears, 0, 0)) {
		bad = append(bad, httpx.FieldError{Name: "starts_at", Code: "too_far"})
	}
	if ends != nil {
		switch {
		case !ends.After(starts):
			bad = append(bad, httpx.FieldError{Name: "ends_at", Code: "before_start"})
		case !ends.After(now):
			bad = append(bad, httpx.FieldError{Name: "ends_at", Code: "in_the_past"})
		}
	}
	return bad
}

// announcementChange judges a change of an announcement that tenants can already see: after the start only the texts and the end change (8.1).
// Everything that decides who gets it and when, and how loud it is, must equal the row. Times compare at the microsecond, which is what the
// column keeps, so a start that went out as text and came back is the same start. It returns the field errors of an end that is no longer
// possible, and whether the change is allowed at all (false is announcement_started).
func announcementChange(cur store.AdminAnnouncement, w store.AnnouncementWrite, now time.Time) (allowed bool, bad []httpx.FieldError) {
	same := cur.Audience == w.Audience && sameID(cur.PlanID, w.PlanID) && sameID(cur.TenantID, w.TenantID) &&
		cur.Severity == w.Severity && cur.Banner == w.Banner && cur.StartsAt.Truncate(time.Microsecond).Equal(w.StartsAt.Truncate(time.Microsecond))
	if !same {
		return false, nil
	}
	if w.EndsAt != nil {
		switch {
		case !w.EndsAt.After(w.StartsAt):
			bad = append(bad, httpx.FieldError{Name: "ends_at", Code: "before_start"})
		case !w.EndsAt.After(now):
			// An end in the past is a cancel; the page has a button for it, and an edit that did it by the back door would leave no trace of why.
			bad = append(bad, httpx.FieldError{Name: "ends_at", Code: "in_the_past"})
		}
	}
	return true, bad
}

// maintenanceShape judges a save of the banner and returns the end it will store. On needs a text (a banner with nothing to say shows nothing)
// and an end that is ahead and at most 7 days away; an end given with the switch off must still be no more than 7 days ahead, since it is kept
// to be used again. On with no end gets the longest one.
func maintenanceShape(on bool, textFA, textEN string, until *time.Time, now time.Time) (end *time.Time, bad []httpx.FieldError) {
	if on && textFA == "" && textEN == "" {
		bad = append(bad, httpx.FieldError{Name: "text_fa", Code: "required"})
	}
	limit := now.Add(maintenanceMaxAhead)
	if until != nil {
		if until.After(limit) {
			bad = append(bad, httpx.FieldError{Name: "until", Code: "too_far_week"})
		}
		if on && !until.After(now) {
			bad = append(bad, httpx.FieldError{Name: "until", Code: "in_the_past"})
		}
		return until, bad
	}
	if on {
		return &limit, bad
	}
	return nil, bad
}

// maintenanceActive says whether tenants see the banner now: the row is on and its end has not passed. A row that is on with no end (which the
// route never writes) counts as running, so a hand-made row is not hidden.
func maintenanceActive(m store.Maintenance, now time.Time) bool {
	return m.Analytics && (m.Until == nil || m.Until.After(now))
}

// Feedback states (8.2).
const (
	fbNew     = "new"
	fbRead    = "read"
	fbReplied = "replied"
	fbClosed  = "closed"
)

// feedbackMoveAllowed is the table of 8.2 for the status route: new to read; new, read and replied to closed; closed to read. Only a reply makes
// replied, so no move leads there, and a move to the state the item is already in is a conflict, not a no-op.
func feedbackMoveAllowed(from, to string) bool {
	switch to {
	case fbRead:
		return from == fbNew || from == fbClosed
	case fbClosed:
		return from == fbNew || from == fbRead || from == fbReplied
	}
	return false
}

// normalizeNewlines gives a reply one line break form: some browsers send CR LF and a paste can carry a lone CR (the same rule as POST /feedback).
func normalizeNewlines(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}
