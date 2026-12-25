package hubctl

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The Server keeps each node's fragments, the credentials of its exits, in private maps: the held rows and the gated read.
// Printing the Server must not print them. It fails when NodeConfigRow.Fragment goes back to a []byte.
func TestServerDoesNotPrintAHeldFragment(t *testing.T) {
	node := uuid.UUID{15: 1}
	rows := []store.NodeConfigRow{{Tag: "exit-a", Fragment: secret.NewBytes([]byte("CANARY-exit-password-do-not-print"))}}
	s := New(Config{})
	s.xray[node] = xrayHeld{rev: 1, rows: rows}
	s.gate[node] = &gated{read: store.HubConfigRead{Found: true, Xray: rows}}
	// The text under the ways fmt writes a byte slice: text, spaced characters, decimal, hex, Go syntax and octal.
	leaks := []string{"CANARY", "C A N A R Y", "67 65 78 65 82 89", "43414e415259", "43414E415259", "0x43, 0x41", "103 101 116 101"}
	clean := func(sink, got string) {
		t.Helper()
		for _, leak := range leaks {
			if strings.Contains(got, leak) {
				t.Errorf("%s printed the fragment: %q", sink, got)
				return
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%o", "%t"} {
		// The Server, then what it holds: fmt stops at the pointers in gate, so the gated read is printed on its own.
		for name, v := range map[string]any{"server": s, "held rows": s.xray, "gated read": *s.gate[node]} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		slog.New(h).Info("x", "server", s, "held", s.xray)
	}
	clean("slog", buf.String())
}
