package budget

// Bound says what stops a guess at a secret on a route that verifies one.
type Bound int

const (
	// BoundScope is a throttle scope of the registry whose source is a subject or a
	// proof, never the network: the budget follows the account or the proof, so a
	// caller that moves networks does not get a fresh one.
	BoundScope Bound = iota + 1
	// BoundRow is a counter on the row of the thing being proved (an OTP challenge
	// has five tries, a ticket five reads or a single take). The row is the subject.
	BoundRow
	// BoundEntropy is a secret too long to guess (at least 128 bits of a random
	// token), so no budget is needed to keep guesses out; the cheap check in front
	// of it is for cost and not for security.
	BoundEntropy
	// BoundNone is a route that checks no secret.
	BoundNone
)

// Verify classifies one operation of an OpenAPI document by how a guess at its
// secret is bounded. The test in this package fails for an operation with
// `x-ctrlz-auth: none` that is not listed, so a new public route cannot go live
// with a network key as its only bound by omission.
type Verify struct {
	Service Service
	// Op is the operationId.
	Op    string
	Bound Bound
	// Scope is the throttle scope for BoundScope.
	Scope string
	// Why names the row or the secret for the other kinds.
	Why string
}

// Verifies returns the classification. Public operations are all listed; of the
// signed-in ones, those that check a secret are.
func Verifies() []Verify {
	otpRow := "otp_challenges.attempts: five tries a challenge, whatever the network"
	return []Verify{
		// ---- tenant, public ----
		{Service: Tenant, Op: "getAuthConfig", Bound: BoundNone, Why: "reads a public document"},
		{Service: Tenant, Op: "getPublicFreeDns", Bound: BoundNone, Why: "reads the free DNS switch and two install addresses; no secret is checked"},
		{Service: Tenant, Op: "loginPassword", Bound: BoundScope, Scope: "login_phone"},
		{Service: Tenant, Op: "requestOtp", Bound: BoundNone, Why: "sends a code and checks none; the sms_counters caps bound it"},
		{Service: Tenant, Op: "loginOtp", Bound: BoundRow, Why: otpRow},
		{Service: Tenant, Op: "loginTotp", Bound: BoundScope, Scope: "totp_user"},
		{Service: Tenant, Op: "passkeyLoginBegin", Bound: BoundNone, Why: "checks nothing; the assertion is checked by the finish"},
		// A sealed ceremony ticket is stateless: opening it costs one HMAC, touches no row and counts no attempt, and the
		// nonce is recorded only after an assertion verified. So there is no counter on a row here, and the bound is the secret:
		// a WebAuthn assertion is a signature under a key the caller does not hold, which cannot be walked. What a wrong
		// assertion costs (a parse and one credential read) is bounded by the network-keyed auth class alone (tenant-r18-10).
		{Service: Tenant, Op: "passkeyLoginFinish", Bound: BoundEntropy, Why: "a WebAuthn assertion is a signature that cannot be guessed; a wrong one costs a parse and a credential read, bounded by the auth class"},
		{Service: Tenant, Op: "refreshSession", Bound: BoundEntropy, Why: "a 160-bit random refresh token under a tag the api checks in process"},
		{Service: Tenant, Op: "register", Bound: BoundRow, Why: otpRow},
		{Service: Tenant, Op: "lookupInvite", Bound: BoundScope, Scope: "invite_use"},
		{Service: Tenant, Op: "resetVerify", Bound: BoundRow, Why: otpRow},
		{Service: Tenant, Op: "resetPasskeyBegin", Bound: BoundRow, Why: "auth_tickets.attempts: five reads a ticket"},
		{Service: Tenant, Op: "resetPasskeyFinish", Bound: BoundScope, Scope: "reset_passkey_user"},
		// A reset with a second factor counts its code on totp_sms (an SMS code opened its ticket, round 9); one with none is bounded by the five reads of its
		// ticket (auth_tickets.attempts), and the passkey finish of a reset by reset_passkey_user. The behavioural test of the rows
		// (internal/api TestEveryBoundScopeIsChargedByItsRoute) drives the TOTP case and fails if the scope is another.
		{Service: Tenant, Op: "resetComplete", Bound: BoundScope, Scope: "totp_sms"},
		// The three bearer values of P3 7.1: 160 random bits under a tag the pipeline checks in process, charged to the row they
		// name before any lookup.
		{Service: Tenant, Op: "openShare", Bound: BoundEntropy, Why: "a 160-bit random share link value under a tag the api checks in process"},
		{Service: Tenant, Op: "createShareAppleProfile", Bound: BoundEntropy, Why: "a 160-bit random share link value under a tag the api checks in process"},
		{Service: Tenant, Op: "downloadAppleProfile", Bound: BoundEntropy, Why: "a 160-bit random download link value under a tag the api checks in process"},
		// The claim link of an Endpoint (D82, P3 7.5): 80 random bits under a 50-bit tag the api checks in process. The 80 bits are the
		// secret, so a guess is bounded by entropy and by the 30 a minute of claim-link-value on the value's own hash; the tag only keeps a
		// stranger's random text from reaching the database.
		{Service: Tenant, Op: "pressClaimLink", Bound: BoundEntropy, Why: "an 80-bit random claim link value under a tag the api checks in process, charged to the value's own hash"},
		// ---- tenant, signed in, that check a secret ----
		{Service: Tenant, Op: "reauth", Bound: BoundScope, Scope: "reauth_session"},
		{Service: Tenant, Op: "reauthPasskeyFinish", Bound: BoundScope, Scope: "reauth_passkey_session"},
		{Service: Tenant, Op: "changePassword", Bound: BoundScope, Scope: "totp_session"},
		{Service: Tenant, Op: "confirmPhoneChange", Bound: BoundScope, Scope: "reauth_session"},
		// Delete Account (P5 7.4) charges reauth_session once before any check, as the reauth does, whatever the three proofs say.
		{Service: Tenant, Op: "deleteAccount", Bound: BoundScope, Scope: "reauth_session"},
		{Service: Tenant, Op: "totpConfirm", Bound: BoundScope, Scope: "totp_session"},
		// The lock password of a profile (P2 spec 7): the lock is bounded by the tenant-wide scope, and the unlock by its own scope
		// per profile (and by the tenant-wide one too, which the route spends first).
		{Service: Tenant, Op: "lockProfile", Bound: BoundScope, Scope: "profile_lock_tenant"},
		{Service: Tenant, Op: "unlockProfile", Bound: BoundScope, Scope: "profile_unlock"},
		// ---- admin ----
		{Service: Admin, Op: "adminLogin", Bound: BoundScope, Scope: "admin_login_user"},
		{Service: Admin, Op: "adminTotpFresh", Bound: BoundScope, Scope: "admin_totp_session"},
		{Service: Admin, Op: "changeAdminPassword", Bound: BoundScope, Scope: "admin_reauth"},
		{Service: Admin, Op: "adminTotpConfirm", Bound: BoundScope, Scope: "admin_totp_session"},
	}
}
