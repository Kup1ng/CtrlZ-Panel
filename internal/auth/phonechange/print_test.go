package phonechange_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phonechange"
)

// A confirmed change carries a new device marker cookie, and http.Cookie's String method is the cookie with its value.
//
// Mutation: Confirmed without its Format or its LogValue.
func TestConfirmedDoesNotPrintItsCookie(t *testing.T) {
	const marker = "CANARYmarkerDoNotPrint"
	c := phonechange.Confirmed{Device: &http.Cookie{Name: "__Host-d", Value: marker}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		for name, v := range map[string]any{"confirmed": c, "pointer": &c} {
			if got := fmt.Sprintf(verb, v); strings.Contains(got, marker) {
				t.Errorf("%s of the %s printed the cookie: %q", verb, name, got)
			}
		}
	}
	var j, x bytes.Buffer
	slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", c)
	slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", &c)
	if strings.Contains(j.String()+x.String(), marker) {
		t.Errorf("slog printed the cookie: %q %q", j.String(), x.String())
	}
}
