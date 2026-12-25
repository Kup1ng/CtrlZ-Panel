package tenant

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var (
	tnA  = uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	epA  = uuid.MustParse("00000000-0000-4000-8000-00000000e001")
	prof = uuid.MustParse("00000000-0000-4000-8000-00000000f001")
)

// fakeHost records the calls and answers the live database from the text of the script it is given.
type fakeHost struct {
	calls    []string
	pre      string // the answer to the look at the live database
	dry, run string // the reports of the dry run and of the real copy
	failAt   string
	notes    []map[string]string
	left     []string // what Rotate leaves
	rotated  [][]string
	dumps    int
	// savePanics makes Rotate write its rest after the first entry and die, as a killed process does.
	savePanics bool
}

func (h *fakeHost) rec(c string) error {
	h.calls = append(h.calls, c)
	if h.failAt == c {
		return errors.New(c + " failed")
	}
	return nil
}

func (h *fakeHost) Live(_ context.Context, script string) (string, error) {
	switch {
	case strings.Contains(script, "SELECT 'tenant|'"):
		return h.pre, h.rec("preflight")
	case script == DropScript:
		return "", h.rec("drop")
	case strings.HasSuffix(script, "ROLLBACK;\n"):
		return h.dry, h.rec("dry")
	case strings.HasSuffix(script, "COMMIT;\n"):
		return h.run, h.rec("copy")
	}
	return "", errors.New("an unexpected script")
}
func (h *fakeHost) RecoverScratch(context.Context) error { return h.rec("recover") }
func (h *fakeHost) ScratchRun(_ context.Context, s string) (string, error) {
	if !strings.Contains(s, "CREATE SCHEMA "+Schema) {
		return "", errors.New("not the extract script")
	}
	return "", h.rec("extract")
}
func (h *fakeHost) ScratchDump(context.Context) (string, error) {
	h.dumps++
	return "/nonexistent/dump.sql", h.rec("dump")
}
func (h *fakeHost) ScratchStop(context.Context) error       { return h.rec("scratch-stop") }
func (h *fakeHost) LoadStage(context.Context, string) error { return h.rec("load") }
func (h *fakeHost) Note(_ context.Context, f map[string]string) error {
	h.notes = append(h.notes, f)
	return h.rec("note")
}
func (h *fakeHost) Rotate(_ context.Context, items []string, save func([]string) error) ([]string, error) {
	if h.savePanics {
		_ = save(items[1:])
		panic("killed in the rotation")
	}
	h.rotated = append(h.rotated, items)
	if err := h.rec("rotate"); err != nil {
		return items, err
	}
	// The real host saves what is left after every chunk, which empties the caller's list on a full success.
	if err := save(h.left); err != nil {
		return items, err
	}
	return h.left, nil
}

// gatewayUp is the line of the look at the live database that says a login code can be sent.
const gatewayUp = "gateway|true\n"

const report = "rep|tenants|1|0|1|0|ok\nrep|profiles|1|0|1|0|ok\nrep|rules|3|0|2|1|ok\nrotate|00000000-0000-4000-8000-00000000e001\n"

func newFake() *fakeHost {
	return &fakeHost{pre: "erasure|0\n" + gatewayUp, dry: report, run: report}
}

func opts(t *testing.T) Options {
	return Options{Tenant: tnA, Ops: t.TempDir()}
}

// The whole run for a tenant that is gone: the audit row is written after the dry run and before the copy, with the dry run's numbers; the
// scratch is stopped before the copy is even tried again; the rotation follows the commit; nothing is left in ops.
func TestRunOrderForADeletedTenant(t *testing.T) {
	h := newFake()
	o := opts(t)
	if err := Run(context.Background(), h, o); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(h.calls, ",")
	want := "drop,preflight,recover,extract,dump,drop,load,scratch-stop,dry,note,copy,rotate,drop" // the first drop is the sweep of a killed run's staging schema
	// scratch-stop runs when stageRows returns, before the dry run.
	if got != want {
		t.Fatalf("calls:\n got %s\nwant %s", got, want)
	}
	n := h.notes[0]
	if n["only"] != "whole" || n["inserted"] != "4" || n["refused"] != "1" || n["tenant"] != tnA.String() || n["reason"] != "" {
		t.Fatalf("the note: %v", n)
	}
	if len(h.rotated) != 1 || len(h.rotated[0]) != 1 || h.rotated[0][0] != tnA.String()+" "+epA.String() {
		t.Fatalf("rotated %v", h.rotated)
	}
	if _, err := os.Stat(statePath(o.Ops)); err == nil {
		t.Fatal("tenant-restore.json stayed after a finished rotation")
	}
}

// 13.4 item 4: a live tenant without --only, an erased one without the flag, the flag where there is nothing to undo.
func TestRunRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		pre  string
		o    func(*Options)
		want string
	}{
		"a live tenant with no --only":    {"tenant|active\nerasure|0\n", func(*Options) {}, "--only"},
		"an erased tenant without a flag": {"erasure|1\n", func(*Options) {}, "--undo-erasure"},
		"the flag with nothing to undo":   {"erasure|0\n", func(o *Options) { o.UndoErasure, o.Reason = true, "user_request" }, "no erasure"},
		"a deleting tenant without flag":  {"tenant|deleting\nerasure|1\n", func(*Options) {}, "--undo-erasure"},
		"the flag on an active tenant":    {"tenant|active\nerasure|0\n", func(o *Options) { o.UndoErasure, o.Reason = true, "user_request" }, "not being erased"},
		"--only on a deleted tenant":      {"erasure|0\n", func(o *Options) { o.Only = []Only{{"profile", prof}} }, "--only"},
	} {
		h := newFake()
		h.pre = c.pre + gatewayUp
		o := opts(t)
		c.o(&o)
		err := Run(context.Background(), h, o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		for _, call := range h.calls {
			if call != "preflight" && call != "drop" { // the sweep of a killed run's schema comes first and holds nothing of this run
				t.Errorf("%s: %s ran after a refusal", name, call)
			}
		}
	}
}

func TestRunEraseUndoAndOnlyModes(t *testing.T) {
	h := newFake()
	h.pre = "erasure|1\n" + gatewayUp
	o := opts(t)
	o.UndoErasure, o.Reason = true, "user_request"
	if err := Run(context.Background(), h, o); err != nil {
		t.Fatal(err)
	}
	if n := h.notes[0]; n["only"] != "erasure" || n["reason"] != "user_request" {
		t.Fatalf("the note of an undone erasure: %v", n)
	}
	// A tenant inside its seven days: nothing is recovered, nothing is staged.
	h = newFake()
	h.pre = "tenant|deleting\nerasure|1\n"
	h.dry, h.run = "", ""
	if err := Run(context.Background(), h, o); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.calls {
		if c == "recover" || c == "dump" || c == "load" {
			t.Fatalf("a tenant inside its seven days was recovered: %v", h.calls)
		}
	}
	// --only on a tenant that exists.
	h = newFake()
	h.pre = "tenant|active\nerasure|0\n"
	o = opts(t)
	o.Only = []Only{{"profile", prof}, {"rules", prof}}
	if err := Run(context.Background(), h, o); err != nil {
		t.Fatal(err)
	}
	if n := h.notes[0]; n["only"] != "profile,rules" || n["only-ids"] != prof.String()+","+prof.String() {
		t.Fatalf("the note of --only: %v", n)
	}
}

func TestDryRunChangesNothingAndWritesNoRow(t *testing.T) {
	h := newFake()
	o := opts(t)
	o.DryRun = true
	if err := Run(context.Background(), h, o); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.calls {
		if c == "note" || c == "copy" || c == "rotate" {
			t.Fatalf("a dry run ran %s", c)
		}
	}
	if len(h.notes) != 0 {
		t.Fatal("a dry run wrote an audit row")
	}
	if _, err := os.Stat(statePath(o.Ops)); err == nil {
		t.Fatal("a dry run left a rotation list")
	}
}

// With no audit row the copy is not tried; a copy that fails is reported and its rotation list stays, so that the next run (or the host door)
// rotates whatever came back; a scratch that failed is still removed.
func TestRunFaults(t *testing.T) {
	h := newFake()
	h.failAt = "note"
	o := opts(t)
	if err := Run(context.Background(), h, o); err == nil || strings.Contains(strings.Join(h.calls, ","), "copy") {
		t.Fatalf("the copy ran without its row: %v %v", err, h.calls)
	}
	h = newFake()
	h.failAt = "copy"
	o = opts(t)
	if err := Run(context.Background(), h, o); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("a failed copy: %v", err)
	}
	if st, _ := loadState(o.Ops); st == nil || len(st.Rotate) != 1 {
		t.Fatalf("the rotation list after a failed copy: %+v", st)
	}
	h = newFake()
	h.failAt = "recover"
	if err := Run(context.Background(), h, opts(t)); err == nil {
		t.Fatal("a failed recovery was swallowed")
	}
	if !strings.Contains(strings.Join(h.calls, ","), "scratch-stop") || strings.Contains(strings.Join(h.calls, ","), "note") {
		t.Fatalf("after a failed recovery: %v", h.calls)
	}
	// The copy's report differing from the dry run is an error even if the database let it through.
	h = newFake()
	h.run = "rep|profiles|1|0|1|0|ok\n"
	if err := Run(context.Background(), h, opts(t)); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("a report that differs: %v", err)
	}
}

// 13.4 item 4: killed (or failed) before the rotation of an Endpoint. The rows are in; the list stays; the next `restore tenant` does not
// start before the list is done; `restore rotate-endpoint` finishes it.
func TestKilledBeforeTheRotation(t *testing.T) {
	h := newFake()
	h.left = []string{tnA.String() + " " + epA.String()}
	o := opts(t)
	err := Run(context.Background(), h, o)
	if err == nil || !strings.Contains(err.Error(), "rotate-endpoint") {
		t.Fatalf("a rotation that did not finish: %v", err)
	}
	st, _ := loadState(o.Ops)
	if st == nil || len(st.Rotate) != 1 {
		t.Fatalf("the list: %+v", st)
	}
	// A new restore does not start while the list is open.
	h2 := newFake()
	h2.left = h.left
	if err := Run(context.Background(), h2, o); err == nil || len(h2.notes) != 0 || strings.Contains(strings.Join(h2.calls, ","), "recover") {
		t.Fatalf("a restore started over an open list: %v %v", err, h2.calls)
	}
	// The host door finishes it.
	h3 := newFake()
	var said strings.Builder
	if n, err := FinishRotation(context.Background(), h3, o.Ops, &said); err != nil || n != 0 {
		t.Fatalf("finish: %d %v", n, err)
	}
	// C1-r2-6: the count is of the Endpoints that were rotated, not of what the save callback left in the list.
	if !strings.Contains(said.String(), "1 Endpoints were rotated") {
		t.Fatalf("the success line: %q", said.String())
	}
	if _, err := os.Stat(statePath(o.Ops)); err == nil {
		t.Fatal("the list stayed after it was finished")
	}
	if n, err := FinishRotation(context.Background(), h3, o.Ops, nil); err != nil || n != 0 || len(h3.rotated) != 1 {
		t.Fatalf("nothing is left to rotate: %d %v %d calls", n, err, len(h3.rotated))
	}
}

// A tenant that was not there at the point cannot be restored: the dry run finds no row of it, and nothing is written.
func TestATenantThatWasNotThereAtThePoint(t *testing.T) {
	h := newFake()
	h.dry = "rep|profiles|0|0|0|0|ok\n"
	if err := Run(context.Background(), h, opts(t)); err == nil || !strings.Contains(err.Error(), "does not exist at that point") {
		t.Fatalf("%v", err)
	}
	if len(h.notes) != 0 || strings.Contains(strings.Join(h.calls, ","), "copy") {
		t.Fatalf("something was written: %v", h.calls)
	}
}

// A dry run does not finish another run's rotation.
func TestADryRunLeavesTheOpenRotation(t *testing.T) {
	o := opts(t)
	if err := saveState(o.Ops, state{Tenant: tnA.String(), Rotate: []string{tnA.String() + " " + epA.String()}}); err != nil {
		t.Fatal(err)
	}
	h := newFake()
	o.DryRun = true
	if err := Run(context.Background(), h, o); err != nil {
		t.Fatal(err)
	}
	if len(h.rotated) != 0 {
		t.Fatal("a dry run rotated")
	}
	if st, _ := loadState(o.Ops); st == nil || len(st.Rotate) != 1 {
		t.Fatal("the list was touched")
	}
}

// C1-r1-3: a rotation killed after its first entry leaves the rest in the record, so the next run does not rotate the first again.
func TestARotationKilledInTheMiddleLeavesTheRest(t *testing.T) {
	o := opts(t)
	e2 := epA.String()[:len(epA.String())-1] + "9"
	if err := saveState(o.Ops, state{Tenant: tnA.String(), Rotate: []string{tnA.String() + " " + epA.String(), tnA.String() + " " + e2}}); err != nil {
		t.Fatal(err)
	}
	h := newFake()
	h.savePanics = true
	func() {
		defer func() { _ = recover() }()
		_, _ = FinishRotation(context.Background(), h, o.Ops, nil)
	}()
	st, _ := loadState(o.Ops)
	if st == nil || len(st.Rotate) != 1 || st.Rotate[0] != tnA.String()+" "+e2 {
		t.Fatalf("state after the kill: %+v", st)
	}
}

// TestARestoreNobodyCouldSignInToIsSaidAndStopped (ACCJ-S1-1): a re-made account has no password, authenticator, passkey or recovery code,
// so with no SMS gateway its users cannot sign in. The dry run says so, the real run stops before the recovery unless the flag is given, a
// missing answer counts as no gateway, and the modes that copy no user are not asked.
func TestARestoreNobodyCouldSignInToIsSaidAndStopped(t *testing.T) {
	run := func(pre string, set func(*Options)) (*fakeHost, string, error) {
		h := newFake()
		h.pre = pre
		var out strings.Builder
		o := opts(t)
		o.UndoErasure, o.Reason, o.Out = true, "user_request", &out
		set(&o)
		err := Run(context.Background(), h, o)
		return h, out.String(), err
	}
	const said = "cannot sign in until a gateway is set up"
	for name, gw := range map[string]string{"no gateway": "gateway|false\n", "no answer": ""} {
		h, out, err := run("erasure|1\n"+gw, func(*Options) {})
		if err == nil || !strings.Contains(err.Error(), "--accept-no-sign-in") || !strings.Contains(out, said) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if got := strings.Join(h.calls, ","); got != "drop,preflight" {
			t.Errorf("%s: a stopped run went on: %s", name, got)
		}
	}
	h, out, err := run("erasure|1\ngateway|false\n", func(o *Options) { o.DryRun = true })
	if err != nil || !strings.Contains(out, said) || !strings.Contains(out, "the real run stops here") || !slices.Contains(h.calls, "dry") {
		t.Errorf("the dry run: %v %v\n%s", err, h.calls, out)
	}
	h, out, err = run("erasure|1\ngateway|false\n", func(o *Options) { o.AcceptNoSignIn = true })
	if err != nil || !strings.Contains(out, said) || !slices.Contains(h.calls, "copy") {
		t.Errorf("with the flag: %v %v\n%s", err, h.calls, out)
	}
	_, out, err = run("erasure|1\n"+gatewayUp, func(*Options) {})
	if err != nil || strings.Contains(out, said) {
		t.Errorf("with a gateway: %v\n%s", err, out)
	}
	_, out, err = run("tenant|deleting\nerasure|1\ngateway|false\n", func(*Options) {})
	if err != nil || strings.Contains(out, said) {
		t.Errorf("an account inside its seven days keeps its credentials: %v\n%s", err, out)
	}
	// The predicate is the one of sms_available: a routed gateway whose credentials are usable.
	if !strings.Contains(qGateway, "role IN ('primary', 'fallback') AND NOT g.unusable_now") {
		t.Errorf("the gateway question: %s", qGateway)
	}
}

// The operator reads that a number is left to settle, and the command that settles it, with the tenant (J45-sec2-1).
func TestTheReportNamesTheCommandThatSettlesANumber(t *testing.T) {
	for dry, want := range map[string]bool{report: false, report + "unsettled|1\n": true} {
		h := newFake()
		h.dry = dry
		var out strings.Builder
		o := opts(t)
		o.DryRun, o.Out = true, &out
		if err := Run(context.Background(), h, o); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "`ctrlz restore phone "+o.Tenant.String()+"`"); got != want {
			t.Errorf("the command named %v, want %v:\n%s", got, want, out.String())
		}
	}
}

// The operator reads in the dry run that the account does not come back free (ACCJ-S1-2).
func TestTheReportSaysThatASanctionIsKept(t *testing.T) {
	for dry, want := range map[string]bool{report: false, report + "kept|1\n": true} {
		h := newFake()
		h.dry = dry
		var out strings.Builder
		o := opts(t)
		o.DryRun, o.Out = true, &out
		if err := Run(context.Background(), h, o); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "had ended a suspension or a hold"); got != want {
			t.Errorf("kept said %v, want %v:\n%s", got, want, out.String())
		}
	}
}

// A live schema that records nothing a deletion ended (a release before 0211, after `restore full --release`) is said in the dry run too,
// so the operator does not read the undo as a way back to what the account was (J45-sec3-1).
func TestTheReportSaysThatNoSanctionIsRecorded(t *testing.T) {
	for dry, want := range map[string]bool{report: false, report + "nofacts|1\n": true} {
		h := newFake()
		h.dry = dry
		var out strings.Builder
		o := opts(t)
		o.DryRun, o.Out = true, &out
		if err := Run(context.Background(), h, o); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "does not record what a deletion ended"); got != want {
			t.Errorf("said %v, want %v:\n%s", got, want, out.String())
		}
	}
}
