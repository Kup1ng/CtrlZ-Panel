package audit

import "github.com/google/uuid"

// The admin events of the user routes of P7 (p7-admin-ops 5, package B2): suspend, activate, an Endpoint hold, a reset, a forced logout,
// the deletion of an account and taking it back, the removal of a profile lock, and a new invite link. They sit in a file of their own
// beside the P4 and P6 ones so a package adds events without touching the P1 list. None carries a phone, a password or a note: the note of
// an act lives in tenant_admin_events and ends with the account, which is why it is not here (3 item 4).

// AdminReason is the closed list of why an admin acts (p7-admin-ops 3 item 4), the same eight words as tenant_admin_events.reason and the
// schema AdminReason of the admin document.
type AdminReason string

// The eight reasons.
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

// ResetKind is what an admin reset takes from a user (p7-admin-ops 5.3).
type ResetKind string

// The three kinds.
const (
	ResetPassword ResetKind = "password"
	ResetTOTP     ResetKind = "totp"
	ResetPasskeys ResetKind = "passkeys"
)

// ParseResetKind is the one way a text becomes a ResetKind; ok is false for anything that is not a member.
func ParseResetKind(s string) (ResetKind, bool) {
	k := ResetKind(s)
	return k, k.Valid()
}

// Valid reports membership.
func (k ResetKind) Valid() bool {
	switch k {
	case ResetPassword, ResetTOTP, ResetPasskeys:
		return true
	}
	return false
}

type (
	// TenantSuspend records a suspension and whether the account's DNS was stopped with it.
	TenantSuspend struct {
		Tenant  uuid.UUID   `json:"-"`
		Reason  AdminReason `json:"reason"`
		StopDNS bool        `json:"stop_dns"`
	}
	// TenantActivate records the end of a suspension.
	TenantActivate struct {
		Tenant uuid.UUID   `json:"-"`
		Reason AdminReason `json:"reason"`
	}
	// EndpointHold records the hold or the release of one Endpoint.
	EndpointHold struct {
		Tenant     uuid.UUID   `json:"-"`
		EndpointID uuid.UUID   `json:"endpoint_id"`
		Held       bool        `json:"held"`
		Reason     AdminReason `json:"reason"`
	}
	// UserReset records a reset of a password, a TOTP or the passkeys, and how many sessions and tokens it ended. It never holds the
	// one-time password. It is written only when the reset happened (5.3).
	UserReset struct {
		Tenant          uuid.UUID   `json:"-"`
		UserID          uuid.UUID   `json:"user_id"`
		Kind            ResetKind   `json:"kind"`
		Reason          AdminReason `json:"reason"`
		RevokedSessions int         `json:"revoked_sessions"`
		RevokedTokens   int         `json:"revoked_tokens"`
	}
	// UserLogout records a forced logout (5.4): whether the API tokens went with the sessions, and the counts.
	UserLogout struct {
		Tenant          uuid.UUID   `json:"-"`
		UserID          uuid.UUID   `json:"user_id"`
		Tokens          bool        `json:"tokens"`
		Reason          AdminReason `json:"reason"`
		RevokedSessions int         `json:"revoked_sessions"`
		RevokedTokens   int         `json:"revoked_tokens"`
	}
	// TenantDelete records the start of an erasure (5.5) and whether the statistics were kept.
	TenantDelete struct {
		Tenant        uuid.UUID   `json:"-"`
		KeepAnalytics bool        `json:"keep_analytics"`
		Reason        AdminReason `json:"reason"`
	}
	// TenantUndelete records taking back an admin's deletion inside its first day.
	TenantUndelete struct {
		Tenant uuid.UUID   `json:"-"`
		Reason AdminReason `json:"reason"`
	}
	// ProfileUnlockAdmin records the removal of a profile lock without its password (5.7).
	ProfileUnlockAdmin struct {
		Tenant    uuid.UUID   `json:"-"`
		ProfileID uuid.UUID   `json:"profile_id"`
		Reason    AdminReason `json:"reason"`
	}
	// InviteRenew records a new link for an invite: the new invite is the target, the revoked one is a param. The link is never here.
	InviteRenew struct {
		Invite   uuid.UUID `json:"-"`
		Previous uuid.UUID `json:"previous_id"`
		TTLHours int       `json:"ttl_hours"`
	}
)

func (TenantSuspend) Action() string      { return "tenant.suspend" }
func (TenantActivate) Action() string     { return "tenant.activate" }
func (EndpointHold) Action() string       { return "endpoint.hold" }
func (UserReset) Action() string          { return "user.reset" }
func (UserLogout) Action() string         { return "user.logout" }
func (TenantDelete) Action() string       { return "tenant.delete" }
func (TenantUndelete) Action() string     { return "tenant.undelete" }
func (ProfileUnlockAdmin) Action() string { return "profile.unlock_admin" }
func (InviteRenew) Action() string        { return "invite.renew" }

func (e TenantSuspend) Target() string      { return idTarget("tenant", e.Tenant) }
func (e TenantActivate) Target() string     { return idTarget("tenant", e.Tenant) }
func (e EndpointHold) Target() string       { return idTarget("tenant", e.Tenant) }
func (e UserReset) Target() string          { return idTarget("tenant", e.Tenant) }
func (e UserLogout) Target() string         { return idTarget("tenant", e.Tenant) }
func (e TenantDelete) Target() string       { return idTarget("tenant", e.Tenant) }
func (e TenantUndelete) Target() string     { return idTarget("tenant", e.Tenant) }
func (e ProfileUnlockAdmin) Target() string { return idTarget("tenant", e.Tenant) }
func (e InviteRenew) Target() string        { return idTarget("invite", e.Invite) }

func (TenantSuspend) adminEvent()      {}
func (TenantActivate) adminEvent()     {}
func (EndpointHold) adminEvent()       {}
func (UserReset) adminEvent()          {}
func (UserLogout) adminEvent()         {}
func (TenantDelete) adminEvent()       {}
func (TenantUndelete) adminEvent()     {}
func (ProfileUnlockAdmin) adminEvent() {}
func (InviteRenew) adminEvent()        {}

// p7UserEvents lists a zero value of every event of this file, for the registry.
func p7UserEvents() []AdminEvent {
	return []AdminEvent{
		TenantSuspend{}, TenantActivate{}, EndpointHold{}, UserReset{}, UserLogout{}, TenantDelete{}, TenantUndelete{}, ProfileUnlockAdmin{}, InviteRenew{},
	}
}

// ThrottleCleared is the tenant's own record that an operator cleared the login throttle of the account from the host (`ctrlz unlock-user`,
// p7-admin-ops 5.8). It is a tenant event, not an admin one: the command runs on the host with no admin session, and the tenant's trail is
// where the owner of a locked-out account looks. Scopes is how many throttle keys the command asked to reset, and nothing names the number or the user.
type ThrottleCleared struct {
	Scopes int `json:"scopes"`
}

func (ThrottleCleared) Action() string { return "throttle.cleared" }
func (ThrottleCleared) tenantEvent()   {}
