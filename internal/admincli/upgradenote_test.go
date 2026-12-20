package admincli_test

import "testing"

// The three notes of the upgrade commands (p7-admin-ops 10.9 item 9, package C3): the rows hold the closed names and words; a name off the
// grammar is written as "none" (the row still says an upgrade ran), a bool that is not true or false is a usage error and writes nothing.
// Mutation: letting the release name through as typed would put "<script>" or a phone number in a row that is kept for good.
func TestAuditNoteOfTheUpgradeNotes(t *testing.T) {
	r := newRig(t)
	r.readyAdmin()
	if code := r.run("audit-note", "release.upgraded", "--from", "26.11.0", "--to", "26.12.0"); code != 0 {
		t.Fatalf("release.upgraded: exit %d %q", code, r.errb.String())
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.audit_log WHERE action = 'release.upgraded' AND params = '{"from":"26.11.0","to":"26.12.0"}'::jsonb AND target IS NULL`); n != 1 {
		t.Fatalf("%d release.upgraded rows", n)
	}
	if code := r.run("audit-note", "release.rolled_back", "--from", "26.12.0", "--to", "+989121234567", "--automatic", "true"); code != 0 {
		t.Fatalf("release.rolled_back: exit %d %q", code, r.errb.String())
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.audit_log WHERE action = 'release.rolled_back' AND params = '{"from":"26.12.0","to":"none","automatic":true}'::jsonb`); n != 1 {
		t.Fatalf("%d release.rolled_back rows", n)
	}
	if code := r.run("audit-note", "os.upgraded", "--reboot_required", "false"); code != 0 {
		t.Fatalf("os.upgraded: exit %d %q", code, r.errb.String())
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.audit_log WHERE action = 'os.upgraded' AND params = '{"reboot_required":false}'::jsonb`); n != 1 {
		t.Fatalf("%d os.upgraded rows", n)
	}
	before := r.count(`SELECT count(*) FROM ctrlz.audit_log`)
	for _, bad := range [][]string{
		{"release.rolled_back", "--from", "26.12.0", "--to", "26.11.0"},
		{"release.rolled_back", "--from", "26.12.0", "--to", "26.11.0", "--automatic", "yes"},
		{"os.upgraded"},
		{"os.upgraded", "--reboot_required", "1"},
	} {
		if code := r.run(append([]string{"audit-note"}, bad...)...); code != 2 {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
	if after := r.count(`SELECT count(*) FROM ctrlz.audit_log`); after != before {
		t.Fatalf("refused notes wrote %d rows", after-before)
	}
}
