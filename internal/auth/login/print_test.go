package login_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/login"
)

// A finished login carries its Set-Cookie values, and http.Cookie's String method is the cookie with its token.
//
// Mutation: Result without its Format (%v calls String on every cookie) or its LogValue (the slog JSON handler marshals them).
func TestResultDoesNotPrintItsCookies(t *testing.T) {
	const token = "CANARYsessionDoNotPrint"
	res := login.Result{Cookies: []*http.Cookie{{Name: "__Host-s", Value: token}}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for name, v := range map[string]any{"result": res, "pointer": &res} {
			if got := fmt.Sprintf(verb, v); strings.Contains(got, token) {
				t.Errorf("%s of the %s printed the cookie: %q", verb, name, got)
			}
		}
	}
	var j, x bytes.Buffer
	slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", res)
	slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", &res)
	if strings.Contains(j.String()+x.String(), token) {
		t.Errorf("slog printed the cookie: %q %q", j.String(), x.String())
	}
}
