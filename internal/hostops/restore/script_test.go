package restore

import (
	"context"
	"io"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// printsThenFails is a psql that printed `out` and ended with code 3.
type printsThenFails struct{ out string }

func (p printsThenFails) Run(context.Context, string, ...string) ([]byte, error) { return nil, nil }
func (p printsThenFails) RunStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	return []byte(p.out), &hostops.ExitError{Name: "sh", Code: 3}
}

// The error of a failed script carries the last mark and nothing else that psql printed: a line of a row that looks like the start of a mark
// is not one.
func TestAFailedScriptNamesItsLastMarkAndNoRow(t *testing.T) {
	for out, want := range map[string]string{
		"":                                  "",
		"mark|users\n":                      "users",
		"mark|users\r\nmark|rules\r\nx|1\n": "rules",
		"rep|a|1\nmark|endpoints":           "endpoints",
		"a row with mark|users inside\n":    "",
		"mark|users\nmark|+989120000001 secret\n": "",
	} {
		h := &RealHost{Run: printsThenFails{out}, Script: "/x/host-backup.sh"}
		for database, run := range map[string]func(context.Context, string) (string, error){"database": h.Live, "scratch": h.ScratchRun} {
			got, err := run(context.Background(), Mark("users"))
			if err == nil || got != "" {
				t.Fatalf("%q: %q %v", out, got, err)
			}
			text := "the " + database + " script failed (3)"
			if want != "" {
				text += " at " + want
			}
			if err.Error() != text || ScriptAt(err) != want {
				t.Errorf("%q: %q at %q, want %q", out, err, ScriptAt(err), text)
			}
		}
	}
}
