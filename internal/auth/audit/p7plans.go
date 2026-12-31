package audit

import "github.com/google/uuid"

// The admin events of the plan and caps routes (p7-admin-ops 7, 4). They sit in a file of their own so that P7 adds events without
// touching the P1, P4 or P6 lists. A row names ids, closed words and numbers: never the name or the description of a plan, which are
// free text and which the plan row holds for whoever needs them.

// PlanField names a field of a plan or a limit of an account that a change touched.
type PlanField string

// The fields: the name and the description of a plan, then the twelve limits in the order a page shows them.
const (
	PlanFieldName                PlanField = "name"
	PlanFieldDescription         PlanField = "description"
	PlanFieldProfiles            PlanField = "max_profiles"
	PlanFieldEndpoints           PlanField = "max_endpoints"
	PlanFieldClientsPerEndpoint  PlanField = "max_clients_per_endpoint"
	PlanFieldAuthorizedIPs       PlanField = "max_authorized_ips"
	PlanFieldAPITokens           PlanField = "max_api_tokens"
	PlanFieldRulesPerRequest     PlanField = "max_rules_per_request"
	PlanFieldRulesPerProfile     PlanField = "max_rules_per_profile"
	PlanFieldWildcardsPerProfile PlanField = "max_wildcards_per_profile"
	PlanFieldRealtimeSessions    PlanField = "max_realtime_sessions"
	PlanFieldPublishesPerHour    PlanField = "max_publishes_per_hour"
	PlanFieldIPClaims            PlanField = "max_ip_claims"
	PlanFieldLogRowsPerDay       PlanField = "max_log_rows_per_day"
)

// Valid reports membership.
func (f PlanField) Valid() bool {
	switch f {
	case PlanFieldName, PlanFieldDescription, PlanFieldProfiles, PlanFieldEndpoints, PlanFieldClientsPerEndpoint,
		PlanFieldAuthorizedIPs, PlanFieldAPITokens, PlanFieldRulesPerRequest, PlanFieldRulesPerProfile,
		PlanFieldWildcardsPerProfile, PlanFieldRealtimeSessions, PlanFieldPublishesPerHour, PlanFieldIPClaims, PlanFieldLogRowsPerDay:
		return true
	}
	return false
}

type (
	// PlanCreate records a plan made: its id and the limits it states.
	PlanCreate struct {
		Plan                   uuid.UUID `json:"-"`
		MaxProfiles            int       `json:"max_profiles"`
		MaxEndpoints           int       `json:"max_endpoints"`
		MaxClientsPerEndpoint  int       `json:"max_clients_per_endpoint"`
		MaxAuthorizedIPs       int       `json:"max_authorized_ips"`
		MaxAPITokens           int       `json:"max_api_tokens"`
		MaxRulesPerRequest     int       `json:"max_rules_per_request"`
		MaxRulesPerProfile     int       `json:"max_rules_per_profile"`
		MaxWildcardsPerProfile int       `json:"max_wildcards_per_profile"`
		MaxRealtimeSessions    int       `json:"max_realtime_sessions"`
		MaxPublishesPerHour    int       `json:"max_publishes_per_hour"`
		MaxIPClaims            int       `json:"max_ip_claims"`
		MaxLogRowsPerDay       int       `json:"max_log_rows_per_day"`
	}
	// PlanUpdate records a plan changed: which fields moved and the limits after the change.
	PlanUpdate struct {
		Plan                   uuid.UUID   `json:"-"`
		Fields                 []PlanField `json:"fields"`
		MaxProfiles            int         `json:"max_profiles"`
		MaxEndpoints           int         `json:"max_endpoints"`
		MaxClientsPerEndpoint  int         `json:"max_clients_per_endpoint"`
		MaxAuthorizedIPs       int         `json:"max_authorized_ips"`
		MaxAPITokens           int         `json:"max_api_tokens"`
		MaxRulesPerRequest     int         `json:"max_rules_per_request"`
		MaxRulesPerProfile     int         `json:"max_rules_per_profile"`
		MaxWildcardsPerProfile int         `json:"max_wildcards_per_profile"`
		MaxRealtimeSessions    int         `json:"max_realtime_sessions"`
		MaxPublishesPerHour    int         `json:"max_publishes_per_hour"`
		MaxIPClaims            int         `json:"max_ip_claims"`
		MaxLogRowsPerDay       int         `json:"max_log_rows_per_day"`
	}
	// PlanDefault records the default marker moving to a plan, and which plan held it before (the nil id when it was already there).
	PlanDefault struct {
		Plan     uuid.UUID `json:"-"`
		Previous uuid.UUID `json:"previous"`
	}
	// PlanDelete records a plan removed.
	PlanDelete struct {
		Plan uuid.UUID `json:"-"`
	}
	// TenantPlanChange records an account moved from one plan to another and why.
	TenantPlanChange struct {
		Tenant uuid.UUID   `json:"-"`
		From   uuid.UUID   `json:"from"`
		To     uuid.UUID   `json:"to"`
		Reason AdminReason `json:"reason"`
	}
	// TenantCapsChange records the own limits of an account rewritten: which of the twelve now differ from before, and why.
	TenantCapsChange struct {
		Tenant uuid.UUID   `json:"-"`
		Fields []PlanField `json:"fields"`
		Reason AdminReason `json:"reason"`
	}
)

func (PlanCreate) Action() string       { return "plan.create" }
func (PlanUpdate) Action() string       { return "plan.update" }
func (PlanDefault) Action() string      { return "plan.default" }
func (PlanDelete) Action() string       { return "plan.delete" }
func (TenantPlanChange) Action() string { return "tenant.plan_change" }
func (TenantCapsChange) Action() string { return "tenant.caps_change" }

func (e PlanCreate) Target() string       { return idTarget("plan", e.Plan) }
func (e PlanUpdate) Target() string       { return idTarget("plan", e.Plan) }
func (e PlanDefault) Target() string      { return idTarget("plan", e.Plan) }
func (e PlanDelete) Target() string       { return idTarget("plan", e.Plan) }
func (e TenantPlanChange) Target() string { return idTarget("tenant", e.Tenant) }
func (e TenantCapsChange) Target() string { return idTarget("tenant", e.Tenant) }

func (PlanCreate) adminEvent()       {}
func (PlanUpdate) adminEvent()       {}
func (PlanDefault) adminEvent()      {}
func (PlanDelete) adminEvent()       {}
func (TenantPlanChange) adminEvent() {}
func (TenantCapsChange) adminEvent() {}
