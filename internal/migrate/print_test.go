package migrate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Neither database config prints its password, on its own or as an unexported field of another value, where no method of
// the config is called. It fails when Config.Password or AnalyticsConfig.Password goes back to a string.
func TestConfigsDoNotPrintThePassword(t *testing.T) {
	const pw = "CANARY-password-do-not-print"
	values := map[string]any{
		"config":    Config{Password: secret.New(pw)},
		"analytics": AnalyticsConfig{Password: secret.New(pw)},
		"held": struct {
			pg Config
			ch AnalyticsConfig
		}{Config{Password: secret.New(pw)}, AnalyticsConfig{Password: secret.New(pw)}},
	}
	clean := func(sink, got string) {
		t.Helper()
		if strings.Contains(got, pw) || strings.Contains(got, fmt.Sprintf("%x", pw)) {
			t.Errorf("%s printed the password: %q", sink, got)
		}
	}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%c"} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
		var buf bytes.Buffer
		for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
			slog.New(h).Info("x", "cfg", v)
		}
		clean("slog of "+name, buf.String())
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		clean("json of "+name, string(b))
	}
}
