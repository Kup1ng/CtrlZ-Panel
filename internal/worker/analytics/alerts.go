package analytics

import (
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
)

// AlertKind is the kind of the alerts of this package: a closed set, because an alert reaches the admin page.
type AlertKind string

// The alerts (7.3, 7.4). Both name a random id: a purge row, or a tenant that is still there.
const (
	// AlertPurgeBacklog is a Clear or an account purge not done 35 days after its raise, or a retention purge that has completed no
	// pass in 35 days.
	AlertPurgeBacklog AlertKind = "purge_backlog"
	// AlertAccountPurgeHeld is an ending account whose purge was refused because a hold or a suspension landed after it began.
	AlertAccountPurgeHeld AlertKind = "account_purge_held"
	// AlertErasureOverdue is an erasure not done 40 days after its request (p7-admin-ops 5.5). It names the erasure by its random id, never
	// the tenant, and stays open until an admin acknowledges it.
	AlertErasureOverdue AlertKind = "erasure_overdue"
)

// Valid reports membership.
func (k AlertKind) Valid() bool {
	return k == AlertPurgeBacklog || k == AlertAccountPurgeHeld || k == AlertErasureOverdue
}

// String is the text of the kind.
func (k AlertKind) String() string { return string(k) }

type alertParams struct {
	Reason AlertKind `json:"reason"`
	ID     uuid.UUID `json:"id"`
}

// alertKey is the dedupe key: one open alert for a kind and an id.
func alertKey(k AlertKind, id uuid.UUID) closed.Key { return closed.NewKey(k, closed.ID(id)) }
