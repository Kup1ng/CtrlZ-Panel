package httpx

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// What the heavy path keeps between its two resolves is the session cookie or the API token itself.
//
// Mutation: heavyIn.cookie or heavyIn.token a plain string again (the literal below then does not compile, and %v prints it).
func TestHeavyInDoesNotPrintTheCredentials(t *testing.T) {
	const cookie, token = "CANARYcookieDoNotPrint", "CANARYtokenDoNotPrint"
	in := heavyIn{cookie: secret.New(cookie), token: secret.New(token), lookupKey: "lookup", tokenID: "id"}
	for name, v := range map[string]any{"in": in, "pointer": &in, "held": struct{ h heavyIn }{in}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c"} {
			// "CANARY" in hex, both cases, for %x and %X.
			if got := fmt.Sprintf(verb, v); strings.Contains(got, "CANARY") || strings.Contains(strings.ToLower(got), "43414e415259") {
				t.Errorf("%s of the %s printed a credential: %q", verb, name, got)
			}
		}
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		if strings.Contains(j.String(), "CANARY") || strings.Contains(x.String(), "CANARY") {
			t.Errorf("slog of the %s printed a credential", name)
		}
	}
}
