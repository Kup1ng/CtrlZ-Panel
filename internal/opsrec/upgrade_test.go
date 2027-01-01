package opsrec

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func fullUpgradeDetail() UpgradeDetail {
	return UpgradeDetail{
		Class: "panel", From: "26.11.0", To: "26.12.0", ManifestVersion: 202612041200, Code: 178, Schema: 178, MinCode: 170,
		Steps:       map[string]string{"preflight": "ok", "backup": "ok", "nodes": "ok", "host": "ok", "stack": "ok", "health": "ok", "finish": "ok"},
		StoppedNode: "00000000-0000-4000-8000-0000000000a1", Error: "unhealthy", Releases: []string{"26.10.0", "26.11.0", "26.12.0"},
		Rollback: "min_code", RollbackTo: "26.11.0", RestoreUntil: "2026-12-04T11:59:59Z", RolledBack: true, NodesOnly: true, RebootRequired: true, Install: true,
	}
}

func upgradeRecord(t *testing.T, d UpgradeDetail) []byte {
	t.Helper()
	b, err := json.MarshalIndent(Record{V: 1, Run: &Run{
		ID: "00000000-0000-4000-8000-000000000001", Kind: KindUpgrade, State: StateFailed, StartedAt: "2026-12-04T12:00:00Z", FinishedAt: "2026-12-04T12:09:00Z",
		Version: "26.12.0", Detail: d.Map(),
	}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// The detail of an upgrade run is read by three programs, so its shape is a golden file: a key that is renamed or dropped in Map changes the
// bytes and fails here, and the same bytes must still pass Decode (the closed shape the admin container accepts: at most 32 keys, plain words).
// Mutation: renaming any key of Map, or writing a step under its bare name, fails the comparison.
func TestUpgradeDetailGoldenAndDecodable(t *testing.T) {
	got := upgradeRecord(t, fullUpgradeDetail())
	want, err := os.ReadFile("testdata/upgrade_run.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the record changed:\n%s\nwant\n%s", got, want)
	}
	if _, err := Decode(bytes.NewReader(got)); err != nil {
		t.Fatalf("the record does not decode: %v", err)
	}
	if n := len(fullUpgradeDetail().Map()); n > 32 {
		t.Fatalf("%d keys, the record allows 32", n)
	}
}

func TestUpgradeDetailRefusesWordsOutsideTheLists(t *testing.T) {
	for name, mut := range map[string]func(*UpgradeDetail){
		"class":    func(d *UpgradeDetail) { d.Class = "kernel" },
		"error":    func(d *UpgradeDetail) { d.Error = "it broke: /etc/x" },
		"rollback": func(d *UpgradeDetail) { d.Rollback = "maybe" },
		"step":     func(d *UpgradeDetail) { d.Steps = map[string]string{"coffee": "ok"} },
		"state":    func(d *UpgradeDetail) { d.Steps = map[string]string{"host": "done"} },
	} {
		d := fullUpgradeDetail()
		mut(&d)
		if err := d.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := fullUpgradeDetail().Check(); err != nil {
		t.Errorf("the full detail: %v", err)
	}
	if !strings.Contains(string(upgradeRecord(t, UpgradeDetail{Class: "os"})), `"class": "os"`) {
		t.Error("an os run carries its class")
	}
}

// C3-SEC-R3-6: rollback_to and restore_until end in a command that an operator pastes into a root shell, so a value with spaces or flags is
// refused where the host tool builds the detail, and the page leaves the line out. Mutation: dropping the two checks of Check accepts the
// first two rows.
func TestUpgradeDetailRefusesAValueThatCouldCarryFlags(t *testing.T) {
	inject := "26.11.0 --yes --to 2026-01-01T00:00:00Z --release 1.0.0"
	for name, mut := range map[string]func(*UpgradeDetail){
		"rollback_to flags":  func(d *UpgradeDetail) { d.RollbackTo = inject },
		"restore_until text": func(d *UpgradeDetail) { d.RestoreUntil = "2026-12-04T11:59:59Z --yes" },
		"rollback_to word":   func(d *UpgradeDetail) { d.RollbackTo = "latest" },
	} {
		d := fullUpgradeDetail()
		mut(&d)
		if err := d.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if SafeRestoreLine(inject, "2026-12-04T11:59:59Z") || SafeRestoreLine("26.11.0", "soon") || !SafeRestoreLine("26.11.0", "2026-12-04T11:59:59Z") {
		t.Error("SafeRestoreLine does not judge a release name and a timestamp")
	}
}
