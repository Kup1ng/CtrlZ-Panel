package audit

import "github.com/google/uuid"

// The events of an administrator's change of a number (p7-admin-ops 5.12). The number is in none of them but the one masked form of the
// request, as every phone in an audit row is.

// PhoneCancelBy is who stopped a change of number before it was made.
type PhoneCancelBy string

// The three: the person, an administrator, or the service (the account stopped being active, the person changed the number with both codes,
// or the change was from before the point of a restore).
const (
	PhoneCancelUser   PhoneCancelBy = "user"
	PhoneCancelAdmin  PhoneCancelBy = "admin"
	PhoneCancelSystem PhoneCancelBy = "system"
)

// Valid reports membership.
func (b PhoneCancelBy) Valid() bool {
	switch b {
	case PhoneCancelUser, PhoneCancelAdmin, PhoneCancelSystem:
		return true
	}
	return false
}

// PhoneChangeOutcome is what the end of the wait came to.
type PhoneChangeOutcome string

// The two: the number was changed, or another account had taken it and the old one stayed.
const (
	PhoneChangeApplied     PhoneChangeOutcome = "applied"
	PhoneChangeUnavailable PhoneChangeOutcome = "unavailable"
)

// Valid reports membership.
func (o PhoneChangeOutcome) Valid() bool {
	switch o {
	case PhoneChangeApplied, PhoneChangeUnavailable:
		return true
	}
	return false
}

// The tenant's own rows. ctrlz_fn writes phone.admin_request, phone.admin_change and the admin's and the system's phone.admin_cancel
// (migration 0212), as TOTPLost is written by its function; Go writes the person's own cancel. The types keep the words in one place.
type (
	// PhoneAdminRequest is a change of number an administrator asked for.
	PhoneAdminRequest struct {
		ChangeID uuid.UUID `json:"change_id"`
	}
	// PhoneAdminCancel is a change stopped before it was made.
	PhoneAdminCancel struct {
		ChangeID uuid.UUID     `json:"change_id"`
		By       PhoneCancelBy `json:"by"`
	}
	// PhoneAdminChange is the end of the wait.
	PhoneAdminChange struct {
		ChangeID uuid.UUID          `json:"change_id"`
		Outcome  PhoneChangeOutcome `json:"outcome"`
	}
)

func (PhoneAdminRequest) Action() string { return "phone.admin_request" }
func (PhoneAdminCancel) Action() string  { return "phone.admin_cancel" }
func (PhoneAdminChange) Action() string  { return "phone.admin_change" }

func (PhoneAdminRequest) tenantEvent() {}
func (PhoneAdminCancel) tenantEvent()  {}
func (PhoneAdminChange) tenantEvent()  {}

// The administrator's rows. The end of the wait has none: the chain is written by the admin role alone, and the worker raises an alert.
//
// None of them carries a phone number, not even masked (T407-admin-S3): a row of this chain outlives the account, and seven of a
// number's digits beside its ids would outlive the erasure with it. The number asked for stays in admin_phone_changes, which change_id
// names and which goes with the tenant.
type (
	// UserPhoneChangeRequest records the request.
	UserPhoneChangeRequest struct {
		Tenant   uuid.UUID   `json:"-"`
		UserID   uuid.UUID   `json:"user_id"`
		ChangeID uuid.UUID   `json:"change_id"`
		Reason   AdminReason `json:"reason"`
	}
	// UserPhoneChangeCancel records an administrator stopping it.
	UserPhoneChangeCancel struct {
		Tenant   uuid.UUID   `json:"-"`
		UserID   uuid.UUID   `json:"user_id"`
		ChangeID uuid.UUID   `json:"change_id"`
		Reason   AdminReason `json:"reason"`
	}
)

func (UserPhoneChangeRequest) Action() string { return "user.phone_change_request" }
func (UserPhoneChangeCancel) Action() string  { return "user.phone_change_cancel" }

func (e UserPhoneChangeRequest) Target() string { return idTarget("tenant", e.Tenant) }
func (e UserPhoneChangeCancel) Target() string  { return idTarget("tenant", e.Tenant) }

func (UserPhoneChangeRequest) adminEvent() {}
func (UserPhoneChangeCancel) adminEvent()  {}
