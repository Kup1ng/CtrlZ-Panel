package hubsign_test

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
)

// The policy key must not print: not by a Signer, and not by a value that holds one in a field of its own, where no method
// of the Signer is called. It fails when Signer.key goes back to an ed25519.PrivateKey.
func TestSignerDoesNotPrintItsKey(t *testing.T) {
	s := hubsign.New(ed25519.NewKeyFromSeed(bytes.Repeat([]byte("CANARY!-"), 4)))
	held := struct{ s hubsign.Signer }{*s}
	// The seed under the ways fmt writes a byte slice: text, spaced characters, decimal, hex, Go syntax and octal.
	leaks := []string{"CANARY", "C A N A R Y", "67 65 78 65 82 89", "43414e415259", "43414E415259", "0x43, 0x41", "103 101 116 101"}
	clean := func(sink, got string) {
		t.Helper()
		for _, leak := range leaks {
			if strings.Contains(got, leak) {
				t.Errorf("%s printed the key: %q", sink, got)
				return
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%o", "%t"} {
		for name, v := range map[string]any{"signer": *s, "pointer": s, "held": held} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		slog.New(h).Info("x", "signer", s, "held", held)
	}
	clean("slog", buf.String())
}
