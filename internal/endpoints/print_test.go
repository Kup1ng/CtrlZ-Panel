package endpoints

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/setup"
)

// A built profile holds the DoH URL in its bytes, and a share view holds it in its Resolver view.
//
// Mutations: Profile without Format or LogValue; ShareView without LogValue (the slog JSON handler marshals it, view and token).
func TestProfileAndShareViewDoNotPrintTheToken(t *testing.T) {
	const token = "CANARYtokenDoNotPrintCANARYtoken"
	url := "https://r.dns.example.com/" + token
	p := Profile{Data: []byte(url), FileName: "ctrlz-dns.mobileconfig"}
	sv := ShareView{Name: "n", Resolvers: setup.ResolverView{Ready: true, DoHURL: url}}
	clean := func(how, got string) {
		t.Helper()
		if strings.Contains(got, token) || strings.Contains(got, base64.StdEncoding.EncodeToString(p.Data)) || strings.Contains(got, strings.Trim(fmt.Sprint([]byte(token)), "[]")) {
			t.Errorf("%s printed the token: %q", how, got)
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c"} {
		for name, v := range map[string]any{"profile": p, "profile pointer": &p, "share view": sv, "share view pointer": &sv} {
			clean(verb+" of the "+name, fmt.Sprintf(verb, v))
		}
	}
	for name, v := range map[string]any{"profile": p, "share view": sv, "share view pointer": &sv} {
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		clean("slog json of the "+name, j.String())
		clean("slog text of the "+name, x.String())
	}
}
