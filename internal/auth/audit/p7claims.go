package audit

import "github.com/google/uuid"

// The admin events of the claim routes (p7-admin-ops 6). They sit in a file of their own so that package B3 adds events without touching
// the operations lists of the other phases. A row names ids and closed words, never the note of the act: the note lives in
// tenant_admin_events, which ends with the account, while an audit row is kept for good (p7-admin-ops 4).

type (
	// ClaimSuspend records one claim moved to suspended. Written once for each claim of a batch, in the transaction of that claim.
	ClaimSuspend struct {
		Claim  uuid.UUID   `json:"-"`
		Tenant uuid.UUID   `json:"tenant_id"`
		Reason AdminReason `json:"reason"`
	}
	// ClaimLift records one suspended claim ended. The claim goes to released, not back to active (p7-admin-ops 6.3 as built).
	ClaimLift struct {
		Claim  uuid.UUID   `json:"-"`
		Tenant uuid.UUID   `json:"tenant_id"`
		Reason AdminReason `json:"reason"`
	}
)

func (ClaimSuspend) Action() string { return "claim.suspend" }
func (ClaimLift) Action() string    { return "claim.lift" }

func (e ClaimSuspend) Target() string { return idTarget("claim", e.Claim) }
func (e ClaimLift) Target() string    { return idTarget("claim", e.Claim) }

func (ClaimSuspend) adminEvent() {}
func (ClaimLift) adminEvent()    {}
