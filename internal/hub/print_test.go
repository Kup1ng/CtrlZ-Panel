package hub_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Deps holds every key of the hub at once, and none may print, neither on its own nor as a field of another value. It
// fails when a key of Deps or IngestDeps goes back to a []byte.
func TestDepsDoNotPrintTheKeys(t *testing.T) {
	k := secret.NewBytes([]byte("CANARY-hub-key-do-not-print"))
	d := hub.Deps{NodeCAKeyPEM: k, HubKeyPEM: k, ZoneKeyPEM: k, PolicyKeyPEM: k, BlockRootKey: k, WildcardKeyPEM: k}
	in := hub.IngestDeps{SpoolKeyPEM: k, SpoolKeyPrevPEM: k}
	held := struct {
		d  hub.Deps
		in hub.IngestDeps
	}{d, in}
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
		for name, v := range map[string]any{"deps": d, "pointer": &d, "ingest": in, "ingest pointer": &in, "held": held} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	// encoding/json refuses Deps as a whole, for its func fields, and writes nothing of held, which has no exported field: a
	// JSON handler given either never reaches a key. So it gets the key fields, in a struct (encoding/json asks a nested
	// value for its marshal methods) and one by one (slog asks an attribute for LogValue first).
	keys := struct{ NodeCA, Hub, Zone, Policy, BlockRoot, Wildcard, Spool, SpoolPrev any }{
		d.NodeCAKeyPEM, d.HubKeyPEM, d.ZoneKeyPEM, d.PolicyKeyPEM, d.BlockRootKey, d.WildcardKeyPEM, in.SpoolKeyPEM, in.SpoolKeyPrevPEM,
	}
	each := []any{
		"node_ca", d.NodeCAKeyPEM, "hub", d.HubKeyPEM, "zone", d.ZoneKeyPEM, "policy", d.PolicyKeyPEM,
		"block_root", d.BlockRootKey, "wildcard", d.WildcardKeyPEM, "spool", in.SpoolKeyPEM, "spool_prev", in.SpoolKeyPrevPEM,
	}
	var js, text bytes.Buffer
	jl := slog.New(slog.NewJSONHandler(&js, nil))
	jl.Info("x", "keys", keys, "ingest", in)
	jl.Info("x", each...)
	tl := slog.New(slog.NewTextHandler(&text, nil))
	tl.Info("x", "deps", d, "ingest", in, "held", held, "keys", keys)
	tl.Info("x", each...)
	// A handler writes an error text in place of a value it cannot encode, and the check below would then pass on nothing.
	if strings.Contains(js.String(), "!ERROR") {
		t.Errorf("the JSON handler did not encode every value: %q", js.String())
	}
	clean("slog JSON", js.String())
	clean("slog text", text.String())
}
