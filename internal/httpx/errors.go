// Package httpx is the HTTP spine both services share (spec 2.3): panic
// recovery, request ids, client address, host and CSRF checks, body limits, the
// timing floor and the error body. It knows nothing about sessions or the
// database, so the order of the pipeline is the only thing that ties it to the
// auth code.
//
// Nothing here logs a request: no URL, no header, no body. A URL can carry a
// token, and a header a cookie (R21).
package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/cachex"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The error codes of spec 14.3.
const (
	CodeBadRequest           = "bad_request"
	CodeSessionExpired       = "session_expired"
	CodeInvalidCredentials   = "invalid_credentials"
	CodeOTPInvalid           = "otp_invalid"
	CodeOTPExpired           = "otp_expired"
	CodeTOTPInvalid          = "totp_invalid"
	CodeTOTPStepReused       = "totp_step_reused"
	CodeTicketInvalid        = "ticket_invalid"
	CodePasskeyInvalid       = "passkey_invalid"
	CodeCSRFRejected         = "csrf_rejected"
	CodePasswordChangeNeeded = "password_change_required"
	CodeReauthRequired       = "reauth_required"
	CodeAccountSuspended     = "account_suspended"
	CodeRegistrationClosed   = "registration_closed"
	CodeSetupRequired        = "setup_required"
	CodeTOTPFreshRequired    = "totp_fresh_required"
	CodeStepUpRequired       = "step_up_required" // p1-auth 3.5a: the single-use proof of an ask-every-time route is missing, spent, expired or for another request
	CodeNotFound             = "not_found"
	CodeInviteInvalid        = "invite_invalid"
	CodePasskeyUnavailable   = "passkey_unavailable"
	CodeConflict             = "conflict"
	CodePhoneUnavailable     = "phone_unavailable"
	CodeTOTPAlreadyEnabled   = "totp_already_enabled"
	CodeTOTPNotEnabled       = "totp_not_enabled"
	CodeTOTPNotPending       = "totp_not_pending"
	CodeEnforcePrecondition  = "enforce_precondition_failed"
	CodePasswordNotOneTime   = "password_not_one_time"
	CodeTooLarge             = "too_large"
	CodeValidationFailed     = "validation_failed"
	CodeInvalidPhone         = "invalid_phone"
	CodePasswordWeak         = "password_weak"
	CodeRateLimited          = "rate_limited"
	CodeTooManyAttempts      = "too_many_attempts"
	CodeOTPLimited           = "otp_limited"
	CodeOTPLocked            = "otp_locked"
	CodeInternal             = "internal"
	CodeServiceUnavailable   = "service_unavailable"
	CodeServerBusy           = "server_busy"
	CodeSMSUnavailable       = "sms_unavailable"
	CodeProfileLocked        = "profile_locked"
	CodeProfileInUse         = "profile_in_use"
	CodeKeyReused            = "idempotency_key_reused"
	CodeJobRunning           = "job_running"
	CodeEndpointHeld         = "endpoint_held"
	CodeDestinationsLost     = "destinations_lost"
	CodeTokenNotAllowed      = "token_not_allowed"
	CodeTokenInvalid         = "token_invalid"
	CodeTokenIPNotAllowed    = "token_ip_not_allowed"
	CodeTokenReadOnly        = "token_read_only"
	CodeIPUnavailable        = "ip_unavailable"
	CodeIPSuspended          = "ip_suspended"
	CodeNeedsAdminApproval   = "needs_admin_approval"
	CodeSetupUnavailable     = "setup_unavailable"
	CodeLegacyDNSOff         = "legacy_dns_off"
	CodeEndpointDisabled     = "endpoint_disabled"

	// P5 (p5-analytics 7.1, 7.4): a decrease of retention that was not confirmed (422), and an account that an admin holds, which a
	// user does not end by leaving (409).
	CodeConfirmRequired = "confirm_required"
	CodeAccountHeld     = "account_held"

	// P4 nodes (p4-nodes 9.4). CodeNodeKeyReused is `key_reused`; CodeKeyReused above is the idempotency key's.
	CodeFingerprintMismatch = "fingerprint_mismatch"
	CodeEnrollmentState     = "enrollment_state"
	CodeNodeKeyReused       = "key_reused"
	CodeNodeLimitReached    = "node_limit_reached"
	CodeAddressRefused      = "address_refused"
	// CodeAddressReused is an advertised address that has had another role (SC 5.2b, No role change); CodeNodeOutdated is an enrolment record whose
	// node_version is below the first D82 release (SC 5.2b, Mixed versions).
	CodeAddressReused = "address_reused"
	// CodeAddressClaimed is an advertised dns or free address that a tenant's claim holds (P3 4.6, Node and panel addresses): a node never takes it. 409, and the body
	// names no tenant, Endpoint or claim.
	CodeAddressClaimed = "address_claimed"
	CodeNodeOutdated   = "node_outdated"
	CodeTableInvalid   = "table_invalid"
	// The state and pair codes of the node routes (p4-nodes 9.4).
	CodeNodeState   = "node_state"
	CodeNodePaired  = "node_paired"
	CodeNodeInTable = "node_in_table"
	// CodeNodeCatalogMissing is a pair route that names a node whose dns holds no catalogue set while a version is current (p6-catalog 11.3, 15.3).
	CodeNodeCatalogMissing = "node_catalog_missing"
	CodeSecondPeer         = "second_peer"
	CodeGlobalPairNeeded   = "global_pair_required"
	CodePairInUse          = "pair_in_use"
	CodeUpstreamLoop       = "upstream_loop"
	// CodeLocationsLost is a change of the global pair that takes a location away and does not name it as confirmed (p4b-proxy 13.1).
	CodeLocationsLost = "locations_lost"

	// The settings and certificate codes (p4-nodes 9.4).
	CodeQPSOutOfRange    = "qps_out_of_range"
	CodeNodesOutdated    = "nodes_outdated"
	CodeDomainInvalid    = "domain_invalid"
	CodeTransitionActive = "transition_active"
	CodeCertInvalid      = "cert_invalid"
	CodeCertKeyMismatch  = "cert_key_mismatch"
	CodeCertNotPublic    = "cert_not_public"
	CodeCertExpiring     = "cert_expiring"

	// The Xray config and location codes of the admin routes (p4b-proxy 13.1).
	CodeXrayTooLarge    = "xray_too_large"
	CodeXrayRejected    = "xray_rejected"
	CodeXrayUnknownKeys = "xray_unknown_keys"
	CodeXrayLeftOut     = "xray_left_out"
	CodeXrayConfigLimit = "xray_config_limit"
	CodeTagTaken        = "tag_taken"
	CodeLocationInvalid = "location_invalid"
	// The resolver document (p4b-proxy 8.1, 8.3).
	CodeResolverInvalid        = "resolver_invalid"
	CodeViaLocationUnavailable = "via_location_unavailable"
	CodeViaLocationKind        = "via_location_kind"
	// The block page routes (p4b-proxy 13.2).
	CodeAssetInvalid = "asset_invalid"
	CodeAssetLimit   = "asset_limit"
	CodeNotReady     = "not_ready"
	CodeUnblockState = "unblock_state"
	// The analytics routes (p5-analytics 6.2, 6.3, 8.2, 8.3).
	CodeAnalyticsUnavailable  = "analytics_unavailable"
	CodeAnalyticsTooHeavy     = "analytics_too_heavy"
	CodeRangeOutsideRetention = "range_outside_retention"
	CodeRealtimeLimit         = "realtime_limit"
	// The filter mode preview (P5 9.1): no Endpoint of the profile logs at the Full level, so there is nothing to judge.
	CodePreviewUnavailable = "preview_unavailable"
	// P5 Domain Test (p5-analytics 8.2, 10.2): the tenant already has two tests running.
	CodeTestRunning = "test_running"

	// P6 operations (p6-ops 10.1): the update classes, the bundle rows, the page upload, ACME and certificates. The list is the one of
	// P6_OPS_ERROR_CODES in packages/api-client/src/errors.ts, which a test holds to this file. CodeNoNodeBundle is the install
	// command's (6.2 item 10): no signed `node` bundle at or above the floor, so no command can be made.
	CodeClassFixed       = "class_fixed"
	CodeClassOfflineOnly = "class_offline_only"
	CodeBundleState      = "bundle_state"
	CodeKindRefused      = "kind_refused"
	CodeBelowMinVersion  = "below_min_version"
	CodeRollbackOpen     = "rollback_open"
	CodeUploadOpen       = "upload_open"
	CodeUploadTooLarge   = "upload_too_large"
	CodeNoSpace          = "no_space"
	CodeChunkOrder       = "chunk_order"
	CodeChunkSize        = "chunk_size"
	CodeUploadHash       = "upload_hash"
	CodeACMEEABNeeded    = "acme_eab_needed"
	CodeCAACA            = "caa_ca"
	CodeCAANotSeen       = "caa_not_seen"
	CodeTermsChanged     = "terms_changed"
	CodeACMENotReady     = "acme_not_ready"
	CodeOrderOpen        = "order_open"
	CodeDomainNotSet     = "domain_not_set"
	CodeZoneNotLive      = "zone_not_live"
	CodeTestWildcardOnly = "test_wildcard_only"
	CodeAutoOff          = "auto_off"
	CodeRevokeUploaded   = "revoke_uploaded"
	CodeRevokeOpen       = "revoke_open"
	// CodeCertNotServable: the row cannot be the owner's choice (p6-ops 5.11): another kind or source, in revocation, or not good
	// for the present host.
	CodeCertNotServable = "cert_not_servable"
	CodeNoNodeBundle    = "no_node_bundle"

	// The catalogue routes of the admin (p6-catalog 15.1, 15.3). The list is P6_CATALOG_ERROR_CODES in packages/api-client/src/errors.ts.
	// domain_refused names its reason (denylist, public_suffix, other_service, limit) as the code of the field it answers on.
	CodeSourceRequired   = "source_required"
	CodeRevisionState    = "revision_state"
	CodeRequestRunning   = "request_running"
	CodeNothingToRestore = "nothing_to_restore"
	CodeSlugTaken        = "slug_taken"
	CodeServicePermanent = "service_permanent"
	CodeDomainRefused    = "domain_refused"
	CodeIranianName      = "iranian_name"
	CodeLogoUnknown      = "logo_unknown"
	CodePatternInvalid   = "pattern_invalid"
	CodeCoversService    = "covers_service"
	CodeTLDRule          = "tld_rule"

	// P7 admin completion (p7-admin-ops 4). Every one is 409: each says that the state the route would change is not the state it needs, or that a
	// bound (a day count, a spacing, a number of rows) is reached; none says anything about the request's own shape (that is 422). The list is the
	// one that sits inline in ERROR_CODES of packages/api-client/src/errors.ts (there is no constant of its own). `mismatch` is a field code (FIELD_ERROR_CODES), not a route error.
	CodeTenantState         = "tenant_state"
	CodePhoneUnsettled      = "phone_unsettled"
	CodeResetTooSoon        = "reset_too_soon"
	CodeResetDailyLimit     = "reset_daily_limit"
	CodeDeleteDailyLimit    = "delete_daily_limit"
	CodeNothingToReset      = "nothing_to_reset"
	CodeUseReissue          = "use_reissue"
	CodeUseForgotPassword   = "use_forgot_password"
	CodeClaimState          = "claim_state"
	CodePlanInUse           = "plan_in_use"
	CodePlanDefault         = "plan_default"
	CodePlanLimit           = "plan_limit"
	CodeAnnouncementLimit   = "announcement_limit"
	CodeAnnouncementStarted = "announcement_started"
	// CLAIMROUTE (p7-admin-ops 6.5): the range an admin adds needs a press of the Endpoint link from inside it in the last 24 hours.
	CodeIPNotProven = "ip_not_proven"
	// P8 (p7-admin-ops 5.12): the user still holds a password an administrator issued, so the number is not moved.
	CodePasswordNotReplaced = "password_not_replaced"
	// P8 (p7-admin-ops 5.11): the account was brought back after a deletion and its user has not signed in since, so nothing that could
	// hand it to someone else is done.
	CodeUserSignInNeeded = "user_sign_in_needed"
)

// FieldError names one invalid field. The code is a stable machine value, never
// the text the user typed.
type FieldError struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// Error is an API error: an HTTP status and a stable code. Handlers return it
// and the strict server writes it. Its text is the code, so it can be wrapped
// and logged without carrying request data.
type Error struct {
	Status     int
	Code       string
	RetryAfter time.Duration
	Fields     []FieldError
}

func (e *Error) Error() string { return e.Code }

// New makes an Error.
func New(status int, code string) *Error { return &Error{Status: status, Code: code} }

// WithRetry returns a copy that tells the client when to try again.
func (e *Error) WithRetry(d time.Duration) *Error {
	c := *e
	c.RetryAfter = d
	return &c
}

// WithFields returns a copy that names the invalid fields.
func (e *Error) WithFields(f ...FieldError) *Error {
	c := *e
	c.Fields = f
	return &c
}

// Constructors for the codes that more than one place raises.
func SessionExpired() *Error { return New(http.StatusUnauthorized, CodeSessionExpired) }
func BadRequest() *Error     { return New(http.StatusBadRequest, CodeBadRequest) }
func NotFound() *Error       { return New(http.StatusNotFound, CodeNotFound) }
func Internal() *Error       { return New(http.StatusInternalServerError, CodeInternal) }

// The refusals of the API token path (P3 6.3). A token that is not a live one of ours is 401, like a session cookie that is not;
// the three 403 refusals say what the token may not do and are given only to a holder of a live value.
func TokenInvalid() *Error    { return New(http.StatusUnauthorized, CodeTokenInvalid) }
func TokenNotAllowed() *Error { return New(http.StatusForbidden, CodeTokenNotAllowed) }
func TokenIPNotAllowed() *Error {
	return New(http.StatusForbidden, CodeTokenIPNotAllowed)
}
func TokenReadOnly() *Error { return New(http.StatusForbidden, CodeTokenReadOnly) }
func Unavailable() *Error   { return New(http.StatusServiceUnavailable, CodeServiceUnavailable) }
func RateLimited(d time.Duration) *Error {
	return New(http.StatusTooManyRequests, CodeRateLimited).WithRetry(d)
}

// body is the JSON of spec 14.3.
type body struct {
	Code        string       `json:"code"`
	RequestID   string       `json:"request_id,omitempty"`
	RetryAfterS int          `json:"retry_after_s,omitempty"`
	Fields      []FieldError `json:"fields,omitempty"`
}

// retrySeconds rounds up, and is never zero for a positive wait: a client told
// "0" would retry at once.
func retrySeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}

// Write sends e as the response. A 429 or 503 with a wait carries Retry-After.
func Write(w http.ResponseWriter, r *http.Request, e *Error) {
	// Recover runs outside RequestID (step 1 before step 2), so a panic response
	// finds the id in the header RequestID already set on this writer.
	id := RequestIDFrom(r.Context())
	if id == "" {
		id = w.Header().Get("X-Request-Id")
	}
	b := body{Code: e.Code, RequestID: id, Fields: e.Fields}
	if s := retrySeconds(e.RetryAfter); s > 0 {
		b.RetryAfterS = s
		w.Header().Set("Retry-After", strconv.Itoa(s))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	// The encoder error is the client having gone; nothing to do about it.
	_ = json.NewEncoder(w).Encode(b)
}

// FromError maps any error a handler returns to the API error to send. It never
// echoes the error text: store errors are already stripped of driver detail, but
// an arbitrary error may not be, and the client needs only the class.
//
// The mapping of store errors is the one of PS section 10 and spec 14.3:
// conflict is 409, a lost connection 503, everything else 500.
func FromError(err error) *Error {
	var e *Error
	switch {
	case errors.As(err, &e):
		return e
	case errors.Is(err, store.ErrConflict):
		return New(http.StatusConflict, CodeConflict)
	case errors.Is(err, store.ErrConnection), errors.Is(err, store.ErrRetry),
		// A cache that cannot vouch for its value any more, or whose load panicked, is a dependency that
		// is down: 503 like the store fault it stands in for, not 500 (round 16, tenant-r16-5). Every error
		// the cache package exports for a failed read is listed in internal/httpx TestEveryCacheFailureIsUnavailable.
		errors.Is(err, cachex.ErrStale), errors.Is(err, cachex.ErrLoadPanicked), errors.Is(err, cachex.ErrReset),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return Unavailable()
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return New(http.StatusRequestEntityTooLarge, CodeTooLarge)
	}
	return Internal()
}

// failCode is the code of a server-side failure as a closed type for the log: the
// codes a 5xx answer carries. Anything else logs as failOther, so a code a handler
// made up from data cannot reach the log through the failure line.
type failCode string

const (
	failOther failCode = "other"
)

// failCodeOf maps a code to its member.
func failCodeOf(code string) failCode {
	switch code {
	case CodeInternal, CodeServiceUnavailable, CodeServerBusy, CodeSMSUnavailable:
		return failCode(code)
	}
	return failOther
}

// Valid reports membership.
func (c failCode) Valid() bool {
	switch string(c) {
	case CodeInternal, CodeServiceUnavailable, CodeServerBusy, CodeSMSUnavailable, string(failOther):
		return true
	}
	return false
}
