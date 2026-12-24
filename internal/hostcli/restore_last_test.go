package hostcli

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestLastIsParsedByEveryRestoreCommand (9.4, 13.4 item 2): `restore full`, `restore tenant` and `restore rehearse` all take --last LINE:HASH, and a malformed
// one is refused before anything is read. Mutation: dropping the flag from any of the three makes its case a usage error of another kind (flag provided but
// not defined), which the second assertion tells apart by the message.
func TestLastIsParsedByEveryRestoreCommand(t *testing.T) {
	hash := strings.Repeat("a", 64)
	a, err := parseLast("7:" + hash)
	if err != nil || a == nil || a.N != 7 || a.Hash != hash {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err := parseLast(""); a != nil || err != nil {
		t.Fatalf("no flag: %+v %v", a, err)
	}
	for _, bad := range []string{"7", "0:" + hash, "x:" + hash, "7:" + hash[:63], "7:" + strings.ToUpper(hash), "7:" + strings.Repeat("g", 64), "-3:" + hash} {
		if _, err := parseLast(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	e, _ := restoreEnv(t)
	rf, code := parseRestoreFull(e, []string{"--last", "3:" + hash})
	if rf == nil || code != 0 || rf.last == nil || rf.last.N != 3 {
		t.Fatalf("restore full: %+v %d", rf, code)
	}
	for _, c := range [][]string{
		{"full", "--last", "bad"},
		{"tenant", "--tenant", uuid.NewString(), "--to", "2026-12-01T10:00:00Z", "--last", "bad"},
		{"rehearse", "--release", "x", "--root-hash", hash, "--last", "bad"},
	} {
		code, _, errb := runRestoreCLI(t, e, RestoreDeps{}, c...)
		if code != ExitUsage || !strings.Contains(errb, "--last takes LINE:HASH") {
			t.Errorf("%v: exit %d, %q", c, code, errb)
		}
	}
}
