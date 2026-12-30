package hubctl_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The wildcard intake key must not print with the value that holds it. It fails when UploadedWildcards.key goes back to a
// []byte, and NewUploadedWildcards with it.
func TestUploadedWildcardsDoesNotPrintTheIntakeKey(t *testing.T) {
	u := hubctl.NewUploadedWildcards(nil, secret.NewBytes([]byte("CANARY-intake-key-do-not-print")), time.Now)
	// The key under the ways fmt writes a byte slice: text, spaced characters, decimal, hex, Go syntax and octal.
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
		clean(verb+" of the pointer", fmt.Sprintf(verb, u))
	}
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		slog.New(h).Info("x", "wildcards", u)
	}
	clean("slog", buf.String())
}
