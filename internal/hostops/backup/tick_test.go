package backup

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

type memRec struct {
	got  []opsrec.Record
	fail bool
}

func (m *memRec) Record(_ context.Context, rec opsrec.Record) error {
	if m.fail {
		return errors.New("admin is down")
	}
	m.got = append(m.got, rec)
	return nil
}

func (m *memRec) statuses() (out []opsrec.Status) {
	for _, r := range m.got {
		if r.Status != nil {
			out = append(out, *r.Status)
		}
	}
	return
}

func (m *memRec) runs() (out []opsrec.Run) {
	for _, r := range m.got {
		if r.Run != nil {
			out = append(out, *r.Run)
		}
	}
	return
}

func TestStatusRowAfterABaseAndAWALSegment(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	r.env.Disk = disks{r.env.Paths.Repo: {30 << 30, 100 << 30}, r.env.Paths.WALArchive: {30 << 30, 100 << 30}, r.env.Paths.Staging: {30 << 30, 100 << 30}}.read
	ctx := testCtx()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	// The segment that holds the base's own WAL (the fake manifest ends at 0/3000100): without it nothing can be restored.
	r.queue("000000010000000000000003", "segment")
	rep, err := r.env.WALRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.env.Tick(ctx, &rep); err != nil {
		t.Fatal(err)
	}
	ss := rec.statuses()
	if len(ss) != 1 {
		t.Fatalf("%d status records", len(ss))
	}
	s := ss[0]
	if !s.Initialised || s.WindowFrom == "" || s.WindowTo == "" || s.Newest["base"].At == "" || s.Newest["wal"].At == "" {
		t.Fatalf("%+v", s)
	}
	if s.FreeBytes != 30<<30 || s.TotalBytes != 100<<30 || s.RecipientHash == "" || len(s.Recipients) != 1 || s.ArmedAt == "" {
		t.Fatalf("%+v", s)
	}
	if err := (opsrec.Record{V: 1, Status: &s}).Validate(); err != nil {
		t.Fatalf("the row is not a valid record: %v", err)
	}
	// What the row says must not raise an alert on a healthy host.
	if got := opsrec.Conditions(opsrec.Facts{Now: r.now, StatusAt: r.now, Status: &s, LastGood: map[opsrec.Kind]time.Time{opsrec.KindBase: r.now}}); len(got) != 1 || got[0] != opsrec.AlertNoOffsite {
		t.Fatalf("alerts on a healthy host (only the missing off-site ack is expected): %v", got)
	}
}

func TestStatusBeforeInitSaysNotInitialised(t *testing.T) {
	r := newRig2(t, false)
	rec := &memRec{}
	r.env.Rec = rec
	if err := r.env.Tick(testCtx(), nil); err != nil {
		t.Fatal(err)
	}
	ss := rec.statuses()
	if len(ss) != 1 || ss[0].Initialised {
		t.Fatalf("%+v", ss)
	}
}

func TestStatusTellsAChangedRecipientFile(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	ctx := testCtx()
	rep, err := r.env.WALRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.env.Tick(ctx, &rep)
	if s := rec.statuses()[0]; s.RecipientsChangedAt != "" {
		t.Fatalf("a first run reads as a change: %q", s.RecipientsChangedAt)
	}
	// A second recipient file with other keys.
	other := newRig(t)
	if err := os.WriteFile(r.env.Paths.RecipientsFile(), other.recips, 0o640); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Hour)
	rep, err = r.env.WALRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.env.Tick(ctx, &rep)
	ss := rec.statuses()
	if got := ss[len(ss)-1].RecipientsChangedAt; got == "" {
		t.Fatal("the change is not in the status row")
	}
}

func TestStatusCarriesTheAuditAndVerifyResults(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	ctx := testCtx()
	if err := r.env.NoteVerify(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := r.env.NoteAudit(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := r.env.WriteStatus(ctx, nil); err != nil {
		t.Fatal(err)
	}
	s := rec.statuses()[0]
	if s.VerifyOK == nil || !*s.VerifyOK || s.AuditOK == nil || *s.AuditOK || s.VerifyAt == "" {
		t.Fatalf("%+v", s)
	}
}

func TestTickRecordsAChangedSecretsSetOnceAndHeadsEveryQuarter(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	dir := filepath.Join(filepath.Dir(r.env.Paths.Repo), "secrets-src")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jwt_key"), []byte("not-a-real-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.env.Paths.SecretsDir = dir
	r.pg.head = []string{"3", "0", ""}
	ctx := testCtx()
	for i := 0; i < 2; i++ {
		if err := r.env.Tick(ctx, nil); err != nil {
			t.Fatal(err)
		}
		r.now = r.now.Add(time.Minute)
	}
	if runs := rec.runs(); len(runs) != 1 || runs[0].Kind != opsrec.KindSecrets || runs[0].State != opsrec.StateOK || runs[0].Detail["reason"] == nil {
		t.Fatalf("%+v", runs)
	}
	if len(r.heads()) != 1 {
		t.Fatalf("%d heads after two minutes", len(r.heads()))
	}
	r.now = r.now.Add(HeadEvery)
	_ = r.env.Tick(ctx, nil)
	if len(r.heads()) != 2 {
		t.Fatalf("%d heads after a quarter hour", len(r.heads()))
	}
	for _, run := range rec.runs() {
		if err := (opsrec.Record{V: 1, Run: &run}).Validate(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTickWritesTheStatusEvenWhenAStepFails(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	r.pg.down = true // the head step cannot ask the database
	err := r.env.Tick(testCtx(), nil)
	if err == nil {
		t.Fatal("a failed head is silent")
	}
	if len(rec.statuses()) != 1 {
		t.Fatal("the status row waited for the failed step")
	}
}

func TestFailedRunRowHasAClosedCodeNotTheErrorText(t *testing.T) {
	r := newRig(t)
	rec := &memRec{}
	r.env.Rec = rec
	err := r.env.RecordRun(testCtx(), opsrec.KindBase, r.now, errors.Join(ErrNoSpace, errors.New("/secret/path/file")), nil)
	if err != nil {
		t.Fatal(err)
	}
	run := rec.runs()[0]
	if run.State != opsrec.StateFailed || run.Detail["code"] != "no_space" {
		t.Fatalf("%+v", run)
	}
	if b := run.Detail["code"].(string); strings.Contains(b, "/") {
		t.Fatal("a path in the code")
	}
}

type sendRunner struct {
	fail  bool
	sent  []string
	calls [][]string
}

func (s *sendRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return s.RunStdin(ctx, nil, name, args...)
}
func (s *sendRunner) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	s.calls = append(s.calls, append([]string{name}, args...))
	if in != nil {
		b, _ := io.ReadAll(in)
		s.sent = append(s.sent, string(b))
	}
	if s.fail {
		return nil, errors.New("exit 1")
	}
	return nil, nil
}

func testRun(kind opsrec.Kind) opsrec.Record {
	return opsrec.Record{V: 1, Run: &opsrec.Run{ID: uuid.NewString(), Kind: kind, State: opsrec.StateOK, StartedAt: "2026-12-01T10:00:00Z", FinishedAt: "2026-12-01T10:00:05Z"}}
}

func TestAdminRecorderKeepsTheNewestOfEachKindWhileTheAdminIsDownAndFlushes(t *testing.T) {
	sr := &sendRunner{fail: true}
	pending := filepath.Join(t.TempDir(), "pending")
	a := AdminRecorder{Run: sr, Script: "/s/host-compose.sh", Pending: pending}
	ctx := testCtx()
	st := opsrec.Record{V: 1, Status: &opsrec.Status{At: "2026-12-01T10:00:00Z"}}
	for _, rec := range []opsrec.Record{testRun(opsrec.KindBase), testRun(opsrec.KindBase), testRun(opsrec.KindSecrets), st, st} {
		if a.Record(ctx, rec) == nil {
			t.Fatal("a failed send is a success")
		}
	}
	ents, _ := os.ReadDir(pending)
	if len(ents) != 3 {
		t.Fatalf("pending holds %d files, want one per kind (base, secrets, status)", len(ents))
	}
	if strings.Join(sr.calls[0], " ") != "sh /s/host-compose.sh admin ops-record" {
		t.Fatalf("%v", sr.calls[0])
	}
	// The admin is back: the next record goes through and flushes the rest.
	sr.fail, sr.sent = false, nil
	if err := a.Record(ctx, testRun(opsrec.KindClickHouse)); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(pending); len(ents) != 0 {
		t.Fatalf("pending still holds %d", len(ents))
	}
	if len(sr.sent) != 4 {
		t.Fatalf("%d sends", len(sr.sent))
	}
}

func TestAdminRecorderRefusesAShapeThatIsNotClosed(t *testing.T) {
	sr := &sendRunner{}
	a := AdminRecorder{Run: sr, Pending: t.TempDir()}
	rec := testRun(opsrec.KindBase)
	rec.Run.Detail = map[string]any{"path": map[string]any{"a": 1}}
	if a.Record(testCtx(), rec) == nil {
		t.Fatal("a nested detail was accepted")
	}
	rec = testRun(opsrec.KindBase)
	rec.Run.Detail = map[string]any{"code": "has a\nnewline"}
	if a.Record(testCtx(), rec) == nil {
		t.Fatal("a detail with a newline was accepted")
	}
	if len(sr.calls) != 0 {
		t.Fatal("a refused record was sent")
	}
	if ents, _ := os.ReadDir(a.Pending); len(ents) != 0 {
		t.Fatal("a refused record was kept")
	}
}

func TestAdminRecorderDropsAPendingFileThatIsNotARecord(t *testing.T) {
	sr := &sendRunner{}
	pending := t.TempDir()
	if err := os.WriteFile(filepath.Join(pending, "run-base.json"), []byte(`{"v":1,"run":{"id":"x"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := AdminRecorder{Run: sr, Pending: pending}
	if err := a.Record(testCtx(), testRun(opsrec.KindSecrets)); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(pending); len(ents) != 0 {
		t.Fatalf("a bad file stays: %v", ents)
	}
	if len(sr.sent) != 1 {
		t.Fatalf("%d sends", len(sr.sent))
	}
}

func TestNightlyExtrasRemoveWhatAKilledRunLeft(t *testing.T) {
	r, _ := chRig(t)
	stale := filepath.Join(r.env.Paths.CHBackups, "ch-20261130T043000Z.zip")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.env.NightlyExtras(testCtx()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Fatal("the plain copy stays")
	}
}

type fakeAudit struct {
	ok    bool
	err   error
	input string
}

func (f *fakeAudit) Verify(_ context.Context, in io.Reader) (bool, error) {
	b, _ := io.ReadAll(in)
	f.input = string(b)
	return f.ok, f.err
}

func TestAuditVerifyGivesTheVerifiedHeadsAndRestoreLinesAndKeepsTheResult(t *testing.T) {
	r := newRig(t)
	fa := &fakeAudit{ok: true}
	r.env.Audit = fa
	r.pg.head = []string{"4", "9", h64("e")}
	r.pg.audit = map[int64]string{9: h64("e")}
	ctx := testCtx()
	if rep, _ := r.env.HeadRun(ctx); !rep.Written {
		t.Fatal("setup")
	}
	vr, err := r.env.Verify(ctx, r.keys, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := r.env.AuditVerify(ctx, vr.Chain)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if !strings.Contains(fa.input, `"kind":"head"`) || !strings.Contains(fa.input, `"audit_id":9`) || !strings.Contains(fa.input, h64("e")) {
		t.Fatalf("input %q", fa.input)
	}
	if c := r.env.LoadChecks(); c.AuditOK == nil || !*c.AuditOK {
		t.Fatalf("%+v", c)
	}
	// A chain that fails the check is kept as failed; a check that could not run changes nothing.
	fa.ok = false
	if ok, err := r.env.AuditVerify(ctx, vr.Chain); err != nil || ok {
		t.Fatalf("%v %v", ok, err)
	}
	if c := r.env.LoadChecks(); c.AuditOK == nil || *c.AuditOK {
		t.Fatalf("%+v", c)
	}
	fa.ok, fa.err = true, errors.New("admin is down")
	if _, err := r.env.AuditVerify(ctx, vr.Chain); err == nil {
		t.Fatal("a check that did not run is a result")
	}
	if c := r.env.LoadChecks(); c.AuditOK == nil || *c.AuditOK {
		t.Fatalf("a check that did not run changed the result: %+v", c)
	}
}

func TestAdminVerifyTellsABrokenChainFromABrokenCall(t *testing.T) {
	sr := &exitRunner{}
	a := AdminRecorder{Run: sr}
	if ok, err := a.Verify(testCtx(), strings.NewReader("")); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	sr.code = auditBrokenExit
	if ok, err := a.Verify(testCtx(), strings.NewReader("")); ok || err != nil {
		t.Fatalf("a broken chain: %v %v", ok, err)
	}
	sr.code = 1
	if _, err := a.Verify(testCtx(), strings.NewReader("")); err == nil {
		t.Fatal("a call that failed is told as a verdict")
	}
}

type exitRunner struct{ code int }

func (x *exitRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return x.RunStdin(ctx, nil, name, args...)
}
func (x *exitRunner) RunStdin(context.Context, io.Reader, string, ...string) ([]byte, error) {
	if x.code == 0 {
		return nil, nil
	}
	return nil, &hostops.ExitError{Code: x.code}
}
