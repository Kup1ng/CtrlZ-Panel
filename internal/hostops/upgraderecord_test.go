package hostops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// fakeRec keeps what the host tool would hand to the admin container.
type fakeRec struct {
	runs    []opsrec.Run
	notes   []string
	failRec bool
	// failNote makes the next calls of NoteErr for this event fail.
	failNote map[string]bool
	fields   map[string]map[string]string
}

func (f *fakeRec) Record(_ context.Context, rec opsrec.Record) error {
	if f.failRec {
		return errors.New("admin is down")
	}
	// What the admin container does first: the closed shape.
	b, _ := json.Marshal(rec)
	if _, err := opsrec.Decode(bytes.NewReader(b)); err != nil {
		return err
	}
	f.runs = append(f.runs, *rec.Run)
	return nil
}

func (f *fakeRec) NoteErr(_ context.Context, event string, fields map[string]string) error {
	if f.failNote[event] {
		return errors.New("note refused")
	}
	if f.fields == nil {
		f.fields = map[string]map[string]string{}
	}
	f.fields[event] = fields
	f.notes = append(f.notes, event)
	return nil
}

// The install records one run, class panel, install true (p7-admin-ops 10.9 item 7): the release in use is known from the first day, and
// the record passes the closed shape of the admin container.
// Mutation: dropping the call from run, or the install flag, fails here; a record the shape refuses is told and never ends the install.
func TestInstallRecordsOneUpgradeRun(t *testing.T) {
	tk := newTreeKit(t)
	k := tk.stage(t, "26.12.0", time.Hour, 1, 0)
	rec := &fakeRec{}
	var out bytes.Buffer
	s := &installRun{env: InstallEnv{Rec: rec, Out: &out, Now: func() time.Time { return installNow }, Paths: InstallPaths{Opt: tk.tree.Opt}}, info: k.Info}
	s.recordInstall(context.Background())
	if len(rec.runs) != 1 {
		t.Fatalf("%d runs recorded", len(rec.runs))
	}
	r := rec.runs[0]
	if r.Kind != opsrec.KindUpgrade || r.State != opsrec.StateOK || r.Version != "26.12.0" || r.Detail["class"] != "panel" || r.Detail["install"] != true {
		t.Errorf("the run is %+v", r)
	}
	if v, _ := r.Detail["manifest_version"].(json.Number); v.String() != "" && v.String() == "0" {
		t.Errorf("manifest_version %v", v)
	}
	rec2 := &fakeRec{failRec: true}
	s.env.Rec = rec2
	s.recordInstall(context.Background())
	if !bytes.Contains(out.Bytes(), []byte("was not sent")) {
		t.Errorf("a failed record was not told: %q", out.String())
	}
}

// An install over a release in use is the documented repair and the earlier releases stay kept: its row names every kept release and does
// not say "no_previous", which would replace the page's way back with a closed one. With nothing else kept the word stands.
// Mutation: writing "no_previous" whatever is kept fails the first row.
func TestRepairInstallDoesNotClaimThereIsNoPreviousRelease(t *testing.T) {
	tk := newTreeKit(t)
	tk.stage(t, "26.11.0", 2*time.Hour, 1, 0)
	k := tk.stage(t, "26.12.0", time.Hour, 1, 0)
	rec := &fakeRec{}
	s := &installRun{env: InstallEnv{Rec: rec, Out: &bytes.Buffer{}, Now: func() time.Time { return installNow }, Paths: InstallPaths{Opt: tk.tree.Opt}}, info: k.Info}
	s.recordInstall(context.Background())
	if len(rec.runs) != 1 {
		t.Fatalf("%d runs recorded", len(rec.runs))
	}
	d := rec.runs[0].Detail
	if w, ok := d["rollback"]; ok {
		t.Errorf("a repair install over kept releases wrote rollback %v", w)
	}
	if got, _ := d["releases"].(string); got != "26.11.0 26.12.0" {
		t.Errorf("releases %q, want both kept", got)
	}

	alone := newTreeKit(t)
	k = alone.stage(t, "26.12.0", time.Hour, 1, 0)
	rec = &fakeRec{}
	s = &installRun{env: InstallEnv{Rec: rec, Out: &bytes.Buffer{}, Now: func() time.Time { return installNow }, Paths: InstallPaths{Opt: alone.tree.Opt}}, info: k.Info}
	s.recordInstall(context.Background())
	if w, _ := rec.runs[0].Detail["rollback"].(string); w != "no_previous" {
		t.Errorf("a first install wrote rollback %q", w)
	}
}
