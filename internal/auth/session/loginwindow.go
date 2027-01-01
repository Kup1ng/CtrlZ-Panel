package session

// LoginMethod is how a tenant session began, as far as the reauth window cares: which proofs the login itself
// gave. Owner decision D88 (2026-12-03): a user who has just signed in with everything a reauth would ask is not
// asked for it again a minute later (before, the first API token after a login with password and code asked for
// the password and a NEW code, and the code of the login could not be reused for 30 seconds).
type LoginMethod int

// The ways a tenant session can open. A new way must be added here and in loginProofs, or the test that walks
// every method (loginwindow_test.go) fails: nothing opens a window by omission.
const (
	LoginPassword     LoginMethod = iota // password only (an account with no authenticator)
	LoginPasswordCode                    // password, then a TOTP or recovery code
	LoginSMS                             // an SMS code only (an account with no authenticator)
	LoginSMSCode                         // an SMS code, then a TOTP or recovery code
	LoginPasskey                         // a passkey assertion with user verification
	loginMethodEnd
)

// Proof is what a login or a reauth has shown: bits of the 3.5 table.
type Proof struct {
	Password bool
	Code     bool // a TOTP code or a recovery code
	SMS      bool // a code sent to the account's own number
	Passkey  bool // an assertion with user verification (the library requires it, 7.5)
}

// loginProofs is the one place that says what each login method proved.
func loginProofs(m LoginMethod) Proof {
	switch m {
	case LoginPassword:
		return Proof{Password: true}
	case LoginPasswordCode:
		return Proof{Password: true, Code: true}
	case LoginSMS:
		return Proof{SMS: true}
	case LoginSMSCode:
		return Proof{SMS: true, Code: true}
	case LoginPasskey:
		return Proof{Passkey: true}
	}
	return Proof{} // an unknown method proves nothing: failing closed leaves the window shut
}

// Met reports whether a proof satisfies the row of the 3.5 table that an account with these factors would be
// asked: a passkey with user verification is enough alone; the password when there is one, and the code when
// there is an authenticator; for an account with neither, the SMS code. An SMS code never counts when the
// account has a password or an authenticator (a SIM swap is the threat, R44), so it is read only for the row of
// neither. The same function states what a window earned at login is worth, so it can never be worth more than a
// reauth of the account would have asked.
func (f Factors) Met(p Proof) bool {
	if p.Passkey {
		return true
	}
	if !f.Password && !f.TOTP {
		return p.SMS
	}
	return (!f.Password || p.Password) && (!f.TOTP || p.Code)
}

// LoginOpensWindow reports whether a login by method m of an account with factors f opens the reauth window.
func LoginOpensWindow(m LoginMethod, f Factors) bool { return f.Met(loginProofs(m)) }
