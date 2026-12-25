package admincli

import (
	"bytes"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
)

// The flag set of audit-note holds the flags of every note, and a name registered twice makes the flag set panic ("flag redefined: to") before it
// parses anything: with --to on both system.restore and release.upgraded the command crashed for every action. The tests that run the command need a
// database and found it late; this one needs none. It builds the set the way runAuditNote does, parses the line each new event is written with and
// reads the event back, so a flag added to a note that another note already owns fails here, and a flag that is read from the wrong field fails too.
func parseAuditNote(t *testing.T, args ...string) (*auditNoteArgs, string) {
	t.Helper()
	var errb bytes.Buffer
	fs := newFlags(Env{Stderr: &errb}, "audit-note")
	a := registerAuditNote(fs)
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		t.Fatalf("%v: %v %v %q", args, pos, err, errb.String())
	}
	return a, pos[0]
}

func TestAuditNoteFlagSetRegistersEveryNameOnce(t *testing.T) {
	a, act := parseAuditNote(t, "release.upgraded", "--from", "26.11.0", "--to", "26.12.0")
	ev, err := a.un.event(act)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ev.(audit.ReleaseUpgraded); !ok || got.From != "26.11.0" || got.To != "26.12.0" || got.Action() != "release.upgraded" {
		t.Fatalf("release.upgraded: %#v", ev)
	}

	a, act = parseAuditNote(t, "release.rolled_back", "--from", "26.12.0", "--to", "26.11.0", "--automatic", "true")
	if ev, err = a.un.event(act); err != nil {
		t.Fatal(err)
	}
	if got, ok := ev.(audit.ReleaseRolledBack); !ok || got.From != "26.12.0" || got.To != "26.11.0" || !got.Automatic || got.Action() != "release.rolled_back" {
		t.Fatalf("release.rolled_back: %#v", ev)
	}

	a, act = parseAuditNote(t, "os.upgraded", "--reboot_required", "true")
	if ev, err = a.un.event(act); err != nil {
		t.Fatal(err)
	}
	if got, ok := ev.(audit.OSUpgraded); !ok || !got.RebootRequired || got.Action() != "os.upgraded" {
		t.Fatalf("os.upgraded: %#v", ev)
	}

	// --to means the point in time for system.restore and the release for the upgrade notes: the same flag, read by each note for its own action.
	a, act = parseAuditNote(t, "system.restore", "--to", "2026-12-01T10:00:00Z", "--timeline", "3", "--parent", "2", "--fork-lsn", "0/1A2B3C",
		"--stopped-at", "100", "--promoted-at", "200", "--head-id", "7", "--clickhouse", "yes")
	sr, err := a.rf.systemRestore()
	if err != nil {
		t.Fatal(err)
	}
	if act != "system.restore" || sr.To == 0 || sr.Timeline != 3 || sr.Parent != 2 || !sr.ClickHouse || sr.Action() != "system.restore" {
		t.Fatalf("system.restore: %#v", sr)
	}
}
