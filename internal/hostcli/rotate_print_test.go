package hostcli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The rotation read from disk holds the private keys of the live and the pending policy key, and no way of printing it may show
// them. It reads through readPolicy, so what is judged is what the three commands hold.
//
// Mutations: liveRaw or nextRaw a plain []byte again (the Reveal below then does not compile, and %v and %s of the struct print the
// key); wipe leaving one of the two keys.
func TestPendingPolicyDoesNotPrintItsKeys(t *testing.T) {
	dir := t.TempDir()
	var bodies [][]byte
	for i, name := range []string{policyKey, nextPolicyKey} {
		pem, err := trust.MarshalPrivate(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(11 + i)}, ed25519.SeedSize)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), pem, 0o600); err != nil {
			t.Fatal(err)
		}
		// The base64 line of the PEM is the key itself; the header lines are the same for every key.
		bodies = append(bodies, bytes.Split(pem, []byte("\n"))[1])
	}
	p, err := readPolicy(Env{SecretsDir: dir})
	if err != nil || p.next == nil {
		t.Fatalf("both keys are on disk: %v", err)
	}

	var forms []string
	for _, b := range bodies {
		// The end of the line is the seed; its start is the fixed header of the encoding.
		tail := b[len(b)-20:]
		forms = append(forms,
			string(tail),
			hex.EncodeToString(tail),
			strings.ToUpper(hex.EncodeToString(tail)),
			strings.Trim(fmt.Sprint(tail), "[]"),
			base64.StdEncoding.EncodeToString(tail[2:17]),
		)
	}
	clean := func(sink, got string) {
		t.Helper()
		for _, f := range forms {
			if strings.Contains(got, f) {
				t.Errorf("%s printed a private policy key", sink)
				return
			}
		}
	}
	values := map[string]any{"policy": p, "pointer": &p, "held": struct{ p pendingPolicy }{p}}
	for name, v := range values {
		for c := 'a'; c <= 'z'; c++ {
			for _, verb := range []string{"%" + string(c), "%" + string(c-'a'+'A'), "%+" + string(c), "%#" + string(c)} {
				clean(verb+" of the "+name, fmt.Sprintf(verb, v))
			}
		}
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		clean("slog json of the "+name, j.String())
		clean("slog text of the "+name, x.String())
		if b, err := json.Marshal(v); err == nil {
			clean("json of the "+name, string(b))
		}
	}

	p.wipe()
	for name, raw := range map[string][]byte{"live": p.liveRaw.Reveal(), "next": p.nextRaw.Reveal()} {
		if len(raw) == 0 || len(bytes.Trim(raw, "\x00")) != 0 {
			t.Errorf("wipe left the %s key", name)
		}
	}
}
