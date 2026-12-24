package audit

// AdminReason is why an administrator acts on one account: the closed list of tenant_admin_events.reason (p7-admin-ops 3 item 4). Every
// route marked R in p7-admin-ops 4 takes one, and an audit row of such a route names it, so the chain says what the act was for while the
// free note lives in tenant_admin_events and ends with the account.
type AdminReason string

// The reasons.
const (
	ReasonUserRequest AdminReason = "user_request"
	ReasonSupport     AdminReason = "support"
	ReasonAbuse       AdminReason = "abuse"
	ReasonPayment     AdminReason = "payment"
	ReasonSecurity    AdminReason = "security"
	ReasonLegal       AdminReason = "legal"
	ReasonTest        AdminReason = "test"
	ReasonOther       AdminReason = "other"
)

// ParseAdminReason is the one way a text becomes an AdminReason; ok is false for anything that is not a member.
func ParseAdminReason(s string) (AdminReason, bool) {
	r := AdminReason(s)
	return r, r.Valid()
}

// Valid reports membership.
func (r AdminReason) Valid() bool {
	switch r {
	case ReasonUserRequest, ReasonSupport, ReasonAbuse, ReasonPayment, ReasonSecurity, ReasonLegal, ReasonTest, ReasonOther:
		return true
	}
	return false
}
