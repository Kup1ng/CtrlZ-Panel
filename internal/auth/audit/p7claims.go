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
	// ClaimAdminAdd records one range an admin made for a tenant (p7-admin-ops 6.5). The row holds ids and the width, never the cidr and never the
	// note: an audit row outlives the account's erasure and keeps ids and times only (5.5), while the claim row keeps the address until then.
	ClaimAdminAdd struct {
		Claim     uuid.UUID   `json:"-"`
		Tenant    uuid.UUID   `json:"tenant_id"`
		Endpoint  uuid.UUID   `json:"endpoint_id"`
		PrefixLen int         `json:"prefix_len"`
		Reason    AdminReason `json:"reason"`
		// ReleasedClaims and ReleasedTenants are the claims of accounts being deleted that the range displaced (migration 0205) and
		// their accounts, paired by position: ids, never an address. What support's act did to other accounts has to be read from this
		// row, because the released claim rows go with the purge and the notice to those accounts is sent after the commit and is not
		// retried. Absent when the range displaced nothing.
		ReleasedClaims  []uuid.UUID `json:"released_claim_ids,omitempty"`
		ReleasedTenants []uuid.UUID `json:"released_tenant_ids,omitempty"`
	}
	// ClaimAdminDelete records one range support took back (p7-admin-ops 6.4). Like the other rows it holds no address.
	ClaimAdminDelete struct {
		Claim  uuid.UUID   `json:"-"`
		Tenant uuid.UUID   `json:"tenant_id"`
		Reason AdminReason `json:"reason"`
	}
)

func (ClaimSuspend) Action() string     { return "claim.suspend" }
func (ClaimLift) Action() string        { return "claim.lift" }
func (ClaimAdminAdd) Action() string    { return "claim.admin_add" }
func (ClaimAdminDelete) Action() string { return "claim.admin_delete" }

func (e ClaimSuspend) Target() string     { return idTarget("claim", e.Claim) }
func (e ClaimLift) Target() string        { return idTarget("claim", e.Claim) }
func (e ClaimAdminAdd) Target() string    { return idTarget("claim", e.Claim) }
func (e ClaimAdminDelete) Target() string { return idTarget("claim", e.Claim) }

func (ClaimSuspend) adminEvent()     {}
func (ClaimLift) adminEvent()        {}
func (ClaimAdminAdd) adminEvent()    {}
func (ClaimAdminDelete) adminEvent() {}
