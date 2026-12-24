package fetch

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The egress_proxy line of a Config may hold a user and a password, and a Config is the kind of value a start-up log or an error
// would format.
//
// Mutation: Config.Proxy a plain string again (compile it by writing the line without secret.New: %v and both slog handlers then
// print it).
func TestAConfigDoesNotPrintTheProxyPassword(t *testing.T) {
	const password = "CANARYproxyPasswordDoNotPrint"
	cfg := Config{Class: ClassRoot, Proxy: secret.New("http://user:" + password + "@10.0.0.5:3128")}
	clean := func(how, got string) {
		t.Helper()
		for _, form := range []string{password, hex.EncodeToString([]byte(password)), base64.StdEncoding.EncodeToString([]byte(password))} {
			if strings.Contains(got, form) || strings.Contains(got, strings.ToUpper(form)) {
				t.Errorf("%s printed the password: %q", how, got)
			}
		}
	}
	held := struct{ c Config }{cfg}
	for c := 'a'; c <= 'z'; c++ {
		for _, verb := range []string{"%" + string(c), "%" + string(c-'a'+'A'), "%+" + string(c), "%#" + string(c)} {
			clean(verb+" of the config", fmt.Sprintf(verb, cfg))
			clean(verb+" of its pointer", fmt.Sprintf(verb, &cfg))
			clean(verb+" of a holder", fmt.Sprintf(verb, held))
		}
	}
	var j, x bytes.Buffer
	slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "cfg", cfg)
	slog.New(slog.NewTextHandler(&x, nil)).Info("x", "cfg", cfg)
	clean("slog json", j.String())
	clean("slog text", x.String())
	if b, err := json.Marshal(cfg); err == nil {
		clean("json", string(b))
	}
}
