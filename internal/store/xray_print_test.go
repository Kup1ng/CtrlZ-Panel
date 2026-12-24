package store_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A fragment holds the credential of an exit, so no value that carries one may print it: not under a verb, not from a
// field of another value, where no method of the value is called, and not through slog. It fails when the Fragment of
// NodeConfigRow, XrayConfig or XrayConfigIn goes back to a []byte.
func TestXrayRowsDoNotPrintTheFragment(t *testing.T) {
	frag := secret.NewBytes([]byte("CANARY-exit-password-do-not-print"))
	row := store.NodeConfigRow{Tag: "exit-a", Fragment: frag}
	read := store.HubConfigRead{Found: true, Xray: []store.NodeConfigRow{row}}
	cfg := store.XrayConfig{Tag: "exit-a", Fragment: frag}
	in := store.XrayConfigIn{Tag: "exit-a", Fragment: frag}
	values := map[string]any{
		"NodeConfigRow": row, "HubConfigRead": read, "XrayConfig": cfg, "XrayConfigIn": in,
		"pointers": []any{&row, &read, &cfg, &in},
		"held": struct {
			row  store.NodeConfigRow
			read store.HubConfigRead
			cfg  store.XrayConfig
			in   store.XrayConfigIn
		}{row, read, cfg, in},
	}
	// The text under the ways fmt and the encoders write a byte slice: text, spaced characters, decimal, hex, Go syntax,
	// octal and base64.
	leaks := []string{"CANARY", "C A N A R Y", "67 65 78 65 82 89", "43414e415259", "43414E415259", "0x43, 0x41", "103 101 116 101", "Q0FOQVJZ"}
	clean := func(sink, got string) {
		t.Helper()
		for _, leak := range leaks {
			if strings.Contains(got, leak) {
				t.Errorf("%s printed the fragment: %q", sink, got)
				return
			}
		}
	}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%o", "%t"} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
		var buf bytes.Buffer
		for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
			slog.New(h).Info("x", "v", v)
		}
		clean("slog of "+name, buf.String())
	}
}
