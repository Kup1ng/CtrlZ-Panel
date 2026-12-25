package hostcli

import (
	"strings"
	"testing"
)

// `restore rehearse` refuses before it takes the lock or reads anything: no --release or --root-hash, a bad --to, and the live server
// without --here (it hands the host the identity).
func TestRestoreRehearseRefusals(t *testing.T) {
	e, _ := restoreEnv(t)
	live := RestoreDeps{Rehearse: RehearseDeps{Installed: func(Env) string { return "1.0.0" }}}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"rehearse"}, "--release and --root-hash"},
		{[]string{"rehearse", "--release", "f"}, "--release and --root-hash"},
		{[]string{"rehearse", "--release", "f", "--root-hash", "h", "--to", "yesterday"}, "--to is a UTC time"},
		{[]string{"rehearse", "--release", "f", "--root-hash", "h"}, "add --here"},
		{[]string{"rehearse", "--release", "f", "--root-hash", "h", "stray"}, ""},
	} {
		code, _, errs := runRestoreCLI(t, e, live, tc.args...)
		if code != ExitUsage || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: exit %d %q", tc.args, code, errs)
		}
	}
}
