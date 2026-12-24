package pwstrength

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Mutation: zxMemo, zxVerdict or reading without its Format (%v walks the memo's keys and the matched
// tokens), or zxVerdict without its LogValue (the slog JSON handler marshals its exported matches).
func TestWorkingValuesDoNotPrintThePassword(t *testing.T) {
	// A dictionary word, so that the matches carry it as a token.
	const canary = "dragonfly"
	c := New()
	z := newZxMemo(nil)
	r := c.scoreReading(canary, z, false, finglishFree)
	m := z.strength(canary)
	if len(r.seq) == 0 || len(m.Seq) == 0 || len(z.seen) == 0 {
		t.Fatal("the working values hold nothing, so the test proves nothing")
	}
	values := map[string]any{"memo": *z, "memo pointer": z, "verdict": m, "verdict pointer": &m, "reading": r, "reading pointer": &r}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if got := fmt.Sprintf(verb, v); got != workingValue {
				// The output is not quoted back: under the mutation it holds the input.
				t.Errorf("%s of the %s is not the fixed word", verb, name)
			}
		}
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		for _, out := range []string{j.String(), x.String()} {
			if strings.Contains(out, canary) || !strings.Contains(out, workingValue) {
				t.Errorf("slog of the %s is not the fixed word", name)
			}
		}
	}
}
