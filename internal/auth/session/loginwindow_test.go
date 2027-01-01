package session

import "testing"

// TestEveryLoginMethodHasAFateForTheWindow walks every login method against every pair of factors and states
// the answer, so a new method (or a changed row of 3.5) cannot slip in unjudged. The cases that must stay shut
// are the SIM-swap rule: an SMS login never opens a window for an account with a password or an authenticator.
func TestEveryLoginMethodHasAFateForTheWindow(t *testing.T) {
	type fx = Factors
	none, pw, tp, both := fx{}, fx{Password: true}, fx{TOTP: true}, fx{Password: true, TOTP: true}
	want := map[LoginMethod]map[fx]bool{
		LoginPassword:     {none: false, pw: true, tp: false, both: false},
		LoginPasswordCode: {none: false, pw: true, tp: true, both: true},
		LoginSMS:          {none: true, pw: false, tp: false, both: false},
		LoginSMSCode:      {none: true, pw: false, tp: true, both: false},
		LoginPasskey:      {none: true, pw: true, tp: true, both: true},
	}
	for m := LoginMethod(0); m < loginMethodEnd; m++ {
		row, ok := want[m]
		if !ok {
			t.Fatalf("login method %d has no row in this test", m)
		}
		for f, w := range row {
			if got := LoginOpensWindow(m, f); got != w {
				t.Errorf("method %d, factors %+v: opens=%v, want %v", m, f, got, w)
			}
		}
	}
	if LoginOpensWindow(loginMethodEnd, both) || LoginOpensWindow(LoginMethod(-1), none) {
		t.Error("an unknown login method opened a window")
	}
}
