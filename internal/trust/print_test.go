package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// The private keys of a rotation must not print. It fails when Signers goes back to a []ed25519.PrivateKey, or SigningKeys
// loses one of its methods.
func TestRotateInputDoesNotPrintItsSigners(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	in := RotateInput{Signers: []ed25519.PrivateKey{key}}
	clean := func(sink, got string) {
		t.Helper()
		// The seed is 32 bytes of 7; base64 of it starts BwcHBwcH.
		for _, leak := range []string{"7 7 7 7", "0x7, 0x7", "07070707", "BwcHBwcH", "\a\a\a\a", `\a\a\a\a`} {
			if strings.Contains(got, leak) {
				t.Errorf("%s printed a signing key: %q", sink, got)
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%c"} {
		for name, v := range map[string]any{"input": in, "pointer": &in, "keys": in.Signers} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	b, err := json.Marshal(in.Signers)
	if err != nil {
		t.Fatal(err)
	}
	clean("json", string(b))
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		slog.New(h).Info("x", "keys", in.Signers, "in", in)
	}
	clean("slog", buf.String())
}
