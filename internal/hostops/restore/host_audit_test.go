package restore

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// argRunner records the whole argument list of every call and answers a function of it.
type argRunner struct {
	mu    sync.Mutex
	calls [][]string
	do    func(args []string) ([]byte, error)
}

func (r *argRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, args)
	r.mu.Unlock()
	if r.do == nil {
		return nil, nil
	}
	return r.do(args)
}
func (r *argRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

const (
	tenA = "00000000-0000-4000-8000-0000000000a1"
	tenB = "00000000-0000-4000-8000-0000000000b2"
	epA1 = "00000000-0000-4000-8000-00000000a001"
	epA2 = "00000000-0000-4000-8000-00000000a002"
	epB1 = "00000000-0000-4000-8000-00000000b001"
)

// The system.restore row is written through the one-off admin container (the running one was stopped in step 2), with the values of the
// restore line and the reasons of the flags, and with no reason a flag did not have.
func TestNoteRestoreArguments(t *testing.T) {
	r := &argRunner{}
	h := &RealHost{Run: r, Script: "/x/host-backup.sh"}
	st := State{To: "2026-12-01T10:00:00Z", Flags: []string{"stale-facts:mistake", "clickhouse"}, Timeline: 2, NewTimeline: 3, ForkLSN: "0/3000060",
		StoppedAt: "2026-12-01T12:00:00Z", PromotedAt: "2026-12-01T12:05:00Z", HeadID: 70, CutHeadID: 90, CutHeadHash: strings.Repeat("c", 64)}
	if err := h.NoteRestore(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	got := filepath.ToSlash(strings.Join(r.calls[0], " "))
	for _, want := range []string{"/x/host-compose.sh admin-oneoff audit-note system.restore", "--to 2026-12-01T10:00:00Z", "--stale-facts mistake", "--clickhouse yes",
		"--timeline 3 --parent 2 --fork-lsn 0/3000060", "--head-id 70 --cut-head-id 90 --cut-head " + strings.Repeat("c", 64)} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "--closing-only") || strings.Contains(got, "--undelete") {
		t.Errorf("a flag that was not given is in %q", got)
	}
	st.StoppedAt = ""
	if err := h.NoteRestore(context.Background(), st); err == nil {
		t.Error("a state without a time of the stop was accepted")
	}
	r.do = func([]string) ([]byte, error) { return nil, errors.New("down") }
	st.StoppedAt = "2026-12-01T12:00:00Z"
	if err := h.NoteRestore(context.Background(), st); err == nil {
		t.Error("a failed note was swallowed")
	}
}

// RotateEndpoints groups the entries by tenant (a tenant's Endpoints in one call, never another tenant's id in it), keeps the entries that were
// not reported rotated, and drops a "missing" one, since an Endpoint that is gone has nothing to rotate.
func TestRotateEndpointsKeepsWhatIsLeft(t *testing.T) {
	r := &argRunner{do: func(a []string) ([]byte, error) {
		// a = [script rotate-endpoint TENANT IDs...]
		var out strings.Builder
		for _, id := range a[3:] {
			switch id {
			case epA1:
				out.WriteString("rotated " + id + "\n")
			case epA2:
				out.WriteString("failed " + id + "\n")
			default:
				out.WriteString("missing " + id + "\n")
			}
		}
		return []byte(out.String()), errors.New("some not rotated")
	}}
	h := &RealHost{Run: r, Script: "/x/host-backup.sh"}
	left, err := h.RotateEndpoints(context.Background(), []string{tenA + " " + epA1, tenB + " " + epB1, tenA + " " + epA2}, nil)
	if err == nil {
		t.Fatal("a failed call was swallowed")
	}
	if len(left) != 1 || left[0] != tenA+" "+epA2 {
		t.Fatalf("left: %v", left)
	}
	if len(r.calls) != 2 {
		t.Fatalf("%d calls", len(r.calls))
	}
	for _, c := range r.calls {
		other := tenB
		if c[2] == tenB {
			other = tenA
		}
		if strings.Contains(strings.Join(c, " "), other) {
			t.Errorf("a call carries two tenants: %v", c)
		}
		if strings.Contains(strings.Join(c[3:], " "), epB1) && c[2] != tenB {
			t.Errorf("B's Endpoint under another tenant: %v", c)
		}
	}
	// A call that does not run at all leaves every entry.
	r.do = func([]string) ([]byte, error) { return nil, errors.New("api container down") }
	left, err = h.RotateEndpoints(context.Background(), []string{tenA + " " + epA1, tenB + " " + epB1}, nil)
	if err == nil || len(left) != 2 {
		t.Fatalf("left %v, err %v", left, err)
	}
	// An entry that is no pair of ids never reaches a command line.
	r.calls = nil
	if _, err := h.RotateEndpoints(context.Background(), []string{tenA + " x; reboot"}, nil); err == nil || len(r.calls) != 0 {
		t.Fatalf("a bad entry was run: %v %v", err, r.calls)
	}
	// A stopped run keeps everything it did not reach.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	left, err = h.RotateEndpoints(ctx, []string{tenA + " " + epA1, tenB + " " + epB1}, nil)
	if err == nil || len(left) != 2 {
		t.Fatalf("a cancelled run: left %v, err %v", left, err)
	}
}

// reportHost is the fake host with the two optional interfaces of step 10.
type reportHost struct {
	*fakeHost
	noteErr, rotErr error
	killAfterSave   bool
	rotate          []string
	notes           int
}

func (h *reportHost) NoteRestore(context.Context, State) error {
	h.calls = append(h.calls, "note")
	if h.noteErr != nil {
		return h.noteErr
	}
	h.notes++
	return nil
}
func (h *reportHost) RotateEndpoints(_ context.Context, items []string, save func([]string) error) ([]string, error) {
	h.calls = append(h.calls, "rotate")
	if h.killAfterSave {
		// The first Endpoint is rotated and written down, and the process dies before the second.
		_ = save(items[1:])
		panic("killed in the rotation")
	}
	if h.rotErr != nil {
		return items[1:], h.rotErr
	}
	h.rotate = append(h.rotate, items...)
	return nil, nil
}
func (h *reportHost) ReplayFacts(ctx context.Context, st State) (Heads, error) {
	hd, err := h.fakeHost.ReplayFacts(ctx, st)
	hd.Rotate = []string{tenA + " " + epA1, tenA + " " + epA2}
	return hd, err
}

// Step 10 writes the audit row after the signed line and before the services start, rotates after they run, and a run that stopped in the
// rotation goes on with what is left and does not write the audit row again.
func TestRunStep10NotesBeforeStartAndRotatesAfter(t *testing.T) {
	r := newRunRig(t)
	rh := &reportHost{fakeHost: r.host}
	r.cfg.Host = rh
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	rh.rotErr = errors.New("api down")
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("a failed rotation ended the restore")
	}
	if !r.open(t) {
		t.Fatal("a restore with Endpoints still to rotate is closed")
	}
	st, _ := Load(Path(r.cfg.Ops))
	if !st.AuditNoted || len(st.Rotate) != 1 || st.Rotate[0] != tenA+" "+epA2 {
		t.Fatalf("state after the failed rotation: %+v", st)
	}
	rh.rotErr = nil
	rh.calls = nil
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if rh.notes != 1 {
		t.Fatalf("the audit row was written %d times", rh.notes)
	}
	if got := strings.Join(rh.calls, ","); got != "start,rotate" {
		t.Fatalf("the second run: %s", got)
	}
	if len(rh.rotate) != 1 || rh.rotate[0] != tenA+" "+epA2 {
		t.Fatalf("the second run rotated %v", rh.rotate)
	}
	if st, _ = Load(Path(r.cfg.Ops)); len(st.Rotate) != 0 || st.FinishedAt == "" {
		t.Fatalf("final state: %+v", st)
	}
}

func TestRunStep10StopsWhenTheAuditRowIsNotWritten(t *testing.T) {
	r := newRunRig(t)
	rh := &reportHost{fakeHost: r.host, noteErr: errors.New("admin down")}
	r.cfg.Host = rh
	ctx := context.Background()
	p, _ := r.cfg.Start(ctx, r.in, nil)
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the missing audit row was swallowed")
	}
	for _, c := range rh.calls {
		if c == "start" {
			t.Fatalf("the services started without the audit row: %v", rh.calls)
		}
	}
}

// C1-r1-3: the list that is still to do is handed to save after every chunk, so a run killed in the middle repeats only what was not rotated,
// and a save that fails stops the run before it rotates more than the record knows.
func TestRotateEndpointsSavesTheRestAfterEveryChunk(t *testing.T) {
	r := &argRunner{do: func(a []string) ([]byte, error) {
		var out strings.Builder
		for _, id := range a[3:] {
			out.WriteString("rotated " + id + "\n")
		}
		return []byte(out.String()), nil
	}}
	h := &RealHost{Run: r, Script: "/x/host-backup.sh"}
	items := []string{tenB + " " + epB1, tenA + " " + epA1, tenA + " " + epA2}
	var saved [][]string
	left, err := h.RotateEndpoints(context.Background(), items, func(rest []string) error {
		saved = append(saved, append([]string(nil), rest...))
		return nil
	})
	if err != nil || len(left) != 0 {
		t.Fatalf("left %v, err %v", left, err)
	}
	// Tenant A goes first (sorted), then B: after A's call only B's entry is left, after B's call nothing.
	if len(saved) != 2 || len(saved[0]) != 1 || saved[0][0] != tenB+" "+epB1 || len(saved[1]) != 0 {
		t.Fatalf("saved lists: %v", saved)
	}
	// A save that fails (the disk is full) stops the run: the second tenant is not touched, and what is left is answered.
	r.calls = nil
	left, err = h.RotateEndpoints(context.Background(), items, func([]string) error { return errors.New("disk full") })
	if err == nil || len(r.calls) != 1 || len(left) != 1 || left[0] != tenB+" "+epB1 {
		t.Fatalf("a failed save: calls %d, left %v, err %v", len(r.calls), left, err)
	}
}

// C1-r1-3 at the level of restore.json: a process killed between two chunks of the rotation leaves the list as the save wrote it, so the
// resume rotates only the Endpoint that was not reached.
func TestAKillInTheRotationLeavesOnlyTheRest(t *testing.T) {
	r := newRunRig(t)
	rh := &reportHost{fakeHost: r.host, killAfterSave: true}
	r.cfg.Host = rh
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { _ = recover() }()
		_ = r.cfg.Run(ctx, p, r.lines)
	}()
	st, err := Load(Path(r.cfg.Ops))
	if err != nil || len(st.Rotate) != 1 || st.Rotate[0] != tenA+" "+epA2 || st.FinishedAt != "" {
		t.Fatalf("state after the kill: %+v, %v", st, err)
	}
	rh.killAfterSave = false
	rh.rotate = nil
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if len(rh.rotate) != 1 || rh.rotate[0] != tenA+" "+epA2 {
		t.Fatalf("the resume rotated %v", rh.rotate)
	}
}

// TestNoteRestoreCarriesSecretsAndKeyLines (9.13 item 17): the flag word `secrets` and the number of key lines reach the audit note. Mutation: dropping
// either case fails the matching Contains.
func TestNoteRestoreCarriesSecretsAndKeyLines(t *testing.T) {
	r := &argRunner{}
	h := &RealHost{Run: r, Script: "/x/host-backup.sh"}
	st := State{Flags: []string{"secrets"}, KeyLines: 2, Timeline: 2, NewTimeline: 3, ForkLSN: "0/3000060", StoppedAt: "2026-12-01T12:00:00Z", PromotedAt: "2026-12-01T12:05:00Z", HeadID: 70}
	if err := h.NoteRestore(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.calls[0], " ")
	if !strings.Contains(got, "--secrets yes") || !strings.Contains(got, "--key-lines 2") {
		t.Fatalf("note: %q", got)
	}
	r.calls = nil
	st.Flags, st.KeyLines = nil, 0
	if err := h.NoteRestore(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.calls[0], " "); strings.Contains(got, "--secrets") || strings.Contains(got, "--key-lines") {
		t.Fatalf("a placing that did not happen is in %q", got)
	}
}

// TestNoteRestoreCarriesTheSkip (R3-7): a restore that skipped its ClickHouse step says so in the row, with the closed word `yes`, and the reason of the skip
// is not on the command line. Mutation: dropping the case leaves a skipped restore indistinguishable from one that never asked for ClickHouse.
func TestNoteRestoreCarriesTheSkip(t *testing.T) {
	r := &argRunner{}
	h := &RealHost{Run: r, Script: "/x/host-backup.sh"}
	st := State{Flags: []string{"skip-clickhouse:user_request"}, Timeline: 2, NewTimeline: 3, ForkLSN: "0/3000060", StoppedAt: "2026-12-01T12:00:00Z", PromotedAt: "2026-12-01T12:05:00Z", HeadID: 70}
	if err := h.NoteRestore(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.calls[0], " ")
	if !strings.Contains(got, "--skip-clickhouse yes") || strings.Contains(got, "user_request") {
		t.Fatalf("note: %q", got)
	}
}
