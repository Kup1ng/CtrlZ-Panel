package hubingest

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The spool keys must not print with the Config, which an Ingest keeps in a field of its own. It fails when SpoolKey or
// SpoolKeyPrev goes back to a []byte.
func TestConfigDoesNotPrintTheSpoolKeys(t *testing.T) {
	k := secret.NewBytes([]byte("CANARY-spool-key-do-not-print"))
	c := Config{SpoolKey: k, SpoolKeyPrev: k}
	held := struct{ c Config }{c}
	// The key under the ways a byte slice is written: text, spaced characters, decimal, hex, Go syntax and octal by fmt, and
	// base64 by encoding/json.
	leaks := []string{"CANARY", "C A N A R Y", "67 65 78 65 82 89", "43414e415259", "43414E415259", "0x43, 0x41", "103 101 116 101", "Q0FOQVJZ"}
	clean := func(sink, got string) {
		t.Helper()
		for _, leak := range leaks {
			if strings.Contains(got, leak) {
				t.Errorf("%s printed a key: %q", sink, got)
				return
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%o", "%t"} {
		for name, v := range map[string]any{"config": c, "pointer": &c, "held": held} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	// encoding/json refuses Config as a whole, for its func fields, and writes nothing of held, which has no exported field: a
	// JSON handler given either never reaches a key. So it gets the key fields, in a struct (encoding/json asks a nested
	// value for its marshal methods) and one by one (slog asks an attribute for LogValue first).
	keys := struct{ Spool, SpoolPrev any }{c.SpoolKey, c.SpoolKeyPrev}
	each := []any{"spool", c.SpoolKey, "spool_prev", c.SpoolKeyPrev}
	var js, text bytes.Buffer
	jl := slog.New(slog.NewJSONHandler(&js, nil))
	jl.Info("x", "keys", keys)
	jl.Info("x", each...)
	tl := slog.New(slog.NewTextHandler(&text, nil))
	tl.Info("x", "config", c, "held", held, "keys", keys)
	tl.Info("x", each...)
	// A handler writes an error text in place of a value it cannot encode, and the check below would then pass on nothing.
	if strings.Contains(js.String(), "!ERROR") {
		t.Errorf("the JSON handler did not encode every value: %q", js.String())
	}
	clean("slog JSON", js.String())
	clean("slog text", text.String())
}
