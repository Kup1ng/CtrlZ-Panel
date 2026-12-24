package restore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// historyHost is the fake host of the run tests, which also keeps the history file.
type historyHost struct {
	*fakeHost
	fail error
}

func (h historyHost) KeepHistory(_ context.Context, timeline int) error {
	h.calls = append(h.calls, "history "+string(rune('0'+timeline)))
	return h.fail
}

// BACKUPFIX-C2-1: the history file of the new timeline is in the repository before the real server starts, and a run that cannot put it
// there stops at step 7, to be resumed.
//
// Mutations: step 7 without KeepHistory, or after Verify (the server has then dropped the file), or going on after its error.
func TestRunKeepsTheHistoryBeforeTheServerStarts(t *testing.T) {
	for _, fail := range []error{nil, errors.New("the repository is full")} {
		r := newRunRig(t)
		h := historyHost{fakeHost: r.host, fail: fail}
		r.cfg.Host = h
		ctx := context.Background()
		p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
		if err != nil {
			t.Fatal(err)
		}
		err = r.cfg.Run(ctx, p, r.lines)
		got := strings.Join(r.host.calls, ",")
		if fail == nil {
			if err != nil || !strings.Contains(got, "recover,history 2,verify,") {
				t.Fatalf("order: %s, %v", got, err)
			}
			continue
		}
		if !errors.Is(err, fail) || !strings.Contains(err.Error(), "step 7") || strings.Contains(got, "verify") {
			t.Fatalf("a failed archive: %s, %v", got, err)
		}
		st, err := Load(Path(r.cfg.Ops))
		if err != nil || st.Step != 6 || st.FinishedAt != "" {
			t.Fatalf("restore.json: %+v %v", st, err)
		}
	}
}

// The real host reads the file of the named timeline from the data directory and gives it to the archive. It goes on only past a case no
// repeat can cure, and it reads nothing that is not a small regular file (the recovery container wrote in there).
//
// Mutations: the newest file taken for the named one, ErrHistoryNotKept stopping the restore, another error swallowed, a read with no limit.
func TestRealHostKeepsTheHistoryOfTheTimeline(t *testing.T) {
	h, _ := newHost(t)
	var out bytes.Buffer
	h.Out = &out
	wal := filepath.Join(h.PGData, "pg_wal")
	if err := os.MkdirAll(wal, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"00000003.history": []byte("three"), "00000004.history": []byte("four"),
		"00000007.history": bytes.Repeat([]byte("x"), maxDataFile+1)} {
		if err := os.WriteFile(filepath.Join(wal, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := h.KeepHistory(ctx, 3); err == nil {
		t.Fatal("a host with no archive kept a history file")
	}
	var names []string
	var answer error
	h.ArchiveHistory = func(_ context.Context, name string, content []byte) error {
		names = append(names, name+"="+string(content))
		return answer
	}
	if err := h.KeepHistory(ctx, 3); err != nil || strings.Join(names, ",") != "00000003.history=three" {
		t.Fatalf("%v %v", names, err)
	}
	answer = errors.New("disk full")
	if err := h.KeepHistory(ctx, 3); !errors.Is(err, answer) {
		t.Fatalf("an error of the archive: %v", err)
	}
	answer = ErrHistoryNotKept
	if err := h.KeepHistory(ctx, 3); err != nil || !strings.Contains(out.String(), "WARNING") {
		t.Fatalf("a file that cannot be kept: %v, %q", err, out.String())
	}
	answer, names = nil, nil
	for _, tl := range []int{6, 7} { // one is not there, one is too large
		if err := h.KeepHistory(ctx, tl); err == nil || len(names) != 0 {
			t.Fatalf("timeline %d: %v %v", tl, names, err)
		}
	}
}

var _ HistoryKeeper = (*RealHost)(nil)
