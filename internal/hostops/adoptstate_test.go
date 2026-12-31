package hostops

import (
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// adoptTestStore has a mutex in place of the flock, which only Linux has; adoptstate_linux_test.go holds the real one. The directory
// does not exist yet, as on a host of the old layout.
func adoptTestStore(t *testing.T) AdoptStore {
	t.Helper()
	var mu sync.Mutex
	return AdoptStore{Dir: filepath.Join(t.TempDir(), "ops"), lock: func(context.Context) (func(), error) {
		mu.Lock()
		return mu.Unlock, nil
	}}
}

const (
	adoptT0 = "2026-12-24T01:20:00Z"
	adoptT1 = "2026-12-24T01:21:00Z"
	adoptT2 = "2026-12-24T01:24:00Z"
	adoptT3 = "2026-12-31T01:24:00Z"
)

func newAdoptRun(id string) AdoptState {
	return AdoptState{Run: id, Release: "1.0.0", ArchiveSHA256: strings.Repeat("a", 64), OldCommit: "09ed8b57", StartedAt: adoptT0, Step: 2}
}

func adoptBytes(t *testing.T, s AdoptStore) string {
	t.Helper()
	b, err := os.ReadFile(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func update(s AdoptStore, change func(*AdoptState)) error {
	_, err := s.Update(context.Background(), change)
	return err
}

type wantVerdict struct {
	action    AdoptAction
	result    string
	untouched bool
	open      bool
}

func checkVerdict(t *testing.T, s AdoptStore, bootRule bool, want wantVerdict) AdoptVerdict {
	t.Helper()
	v := DecideAdopt(s.Load(), bootRule)
	got := wantVerdict{v.Action, v.Result, v.OldUntouched, v.Open}
	if got != want {
		t.Errorf("boot rule %v: verdict %+v, want %+v (%s)", bootRule, got, want, v.Say)
	}
	if v.Say == "" {
		t.Error("a verdict with no sentence")
	}
	// A person is asked about a file that may be months old, after cleanup removed the copy of the tool. Mutation: naming the copy there.
	wantCommand := map[AdoptAction]string{AdoptFinish: hostlock.AdoptStatusCommand, AdoptRevert: hostlock.AdoptBackCommand, AdoptAskPerson: hostlock.AdoptInstalledStatusCommand}[v.Action]
	if v.Command != wantCommand {
		t.Errorf("command %q for %s, want %q", v.Command, v.Action, wantCommand)
	}
	// The refusal of other commands and the table must hold one rule. Mutation: hostlock closing a file on finished_at alone fails the
	// rows with an unknown result.
	open, _ := hostlock.RestoreOpen(filepath.Join(s.Dir, "restore.json"))
	if open != v.Open {
		t.Errorf("the lock says open=%v and the table says open=%v", open, v.Open)
	}
	return v
}

// TestAdoptDecisionTable is the table of 6.4, every row with and without the boot rule, the damaged and missing files of F19 among them.
// Mutations: going back from a file with a result fails the finish rows; going back over a damaged file without the boot rule fails the
// ask rows; skipping the old stack on a damaged file, or on one with stopped_at, fails its untouched column; dropping the boot rule from
// the missing row fails "missing".
func TestAdoptDecisionTable(t *testing.T) {
	const head = `{"run":"r1","started_at":"` + adoptT0 + `"`
	nothing := wantVerdict{action: AdoptNothing}
	finishAdopted := wantVerdict{action: AdoptFinish, result: "adopted", open: true}
	finishReverted := wantVerdict{action: AdoptFinish, result: "reverted", open: true}
	goBackUntouched := wantVerdict{action: AdoptRevert, untouched: true, open: true}
	goBack := wantVerdict{action: AdoptRevert, open: true}
	ask := wantVerdict{action: AdoptAskPerson, open: true}

	both := func(w wantVerdict) [2]wantVerdict { return [2]wantVerdict{w, w} }
	damaged := [2]wantVerdict{ask, goBack} // [no boot rule, boot rule]
	cases := []struct {
		name string
		body string // "-" is no file
		want [2]wantVerdict
	}{
		{"missing", "-", [2]wantVerdict{nothing, {action: AdoptRevert}}},
		{"finished adopted", head + `,"result":"adopted","finished_at":"` + adoptT2 + `"}`, both(nothing)},
		{"finished reverted", head + `,"result":"reverted","finished_at":"` + adoptT2 + `"}`, both(nothing)},
		{"committed, not finished", head + `,"stopped_at":"` + adoptT1 + `","result":"adopted","finished_at":""}`, both(finishAdopted)},
		{"reverted, not finished", head + `,"result":"reverted"}`, both(finishReverted)},
		{"committed, finished_at is a placeholder", head + `,"result":"adopted","finished_at":"pending"}`, both(finishAdopted)},
		// A hand repair can leave a finished file with a field that does not decode: it is finished all the same.
		{"finished, a field of another type", head + `,"step":"4","result":"reverted","finished_at":"` + adoptT2 + `"}`, both(nothing)},
		{"open, nothing stopped", head + `,"stopped_at":"","result":""}`, both(goBackUntouched)},
		{"open, result null", head + `,"result":null}`, both(goBackUntouched)},
		{"open, stopped", head + `,"stopped_at":"` + adoptT1 + `","result":""}`, both(goBack)},
		{"half a file", head + `,"result":"adopted","finis`, damaged},
		{"empty file", "", damaged},
		{"not an object", `["marker-s3cr3t"]`, damaged},
		{"null", `null`, damaged},
		{"empty object", `{}`, damaged},
		{"unknown result", head + `,"result":"committed"}`, damaged},
		{"unknown result with a finished time", head + `,"result":"committed","finished_at":"` + adoptT2 + `"}`, damaged},
		{"a result that is no string", head + `,"result":1,"finished_at":"` + adoptT2 + `"}`, damaged},
		{"a finished time and no result", head + `,"finished_at":"` + adoptT2 + `"}`, damaged},
		{"a field of another type", head + `,"step":"four"}`, damaged},
		{"over the limit", head + `}` + strings.Repeat(" ", hostlock.MaxAdoptBytes), damaged},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := adoptTestStore(t)
			if err := os.MkdirAll(s.Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if c.body != "-" {
				if err := os.WriteFile(s.Path(), []byte(c.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for i, rule := range []bool{false, true} {
				v := checkVerdict(t, s, rule, c.want[i])
				if strings.Contains(v.Say, "s3cr3t") {
					t.Errorf("the sentence quotes the damaged file: %s", v.Say)
				}
				// A person is told where the file is and how to move it aside.
				if v.Action == AdoptAskPerson && !strings.Contains(v.Say, "mv -n "+s.Path()) {
					t.Errorf("no command to move the file aside: %s", v.Say)
				}
			}
			// The table reads and changes nothing.
			if got := adoptBytes(t, s); c.body != "-" && got != c.body {
				t.Error("deciding changed the file")
			}
		})
	}
}

// A directory at the name is a file that can not be read. Mutation: reading ErrNotExist for every failure says "no run".
func TestAdoptUnreadableFileCountsAsOpen(t *testing.T) {
	s := adoptTestStore(t)
	if err := os.MkdirAll(s.Path(), 0o700); err != nil {
		t.Fatal(err)
	}
	checkVerdict(t, s, false, wantVerdict{action: AdoptAskPerson, open: true})
	checkVerdict(t, s, true, wantVerdict{action: AdoptRevert, open: true})
}

type adoptWrite struct {
	name string
	do   func(AdoptStore) error
	// want is the verdict once this write is on the disk, with the boot rule as the run has it at that moment.
	rule bool
	want wantVerdict
}

// TestAdoptCrashAtEachWrite runs both ends write by write. For each write it stops the process between the flush of the new bytes and the
// rename: the file is the one before it, the verdict is that one's, and the same write made again goes on. Mutations: writing in place
// fails the byte check; a writer that removes the file before it writes fails the verdict of the write before; reading a left temporary
// file fails the planted one.
func TestAdoptCrashAtEachWrite(t *testing.T) {
	ctx := context.Background()
	begin := adoptWrite{"begin", func(s AdoptStore) error { return s.Begin(ctx, newAdoptRun("r1"), false) }, true, wantVerdict{action: AdoptRevert, untouched: true, open: true}}
	stop := adoptWrite{"stopped_at", func(s AdoptStore) error {
		return update(s, func(a *AdoptState) { a.StoppedAt, a.Step = adoptT1, 4 })
	}, true, wantVerdict{action: AdoptRevert, open: true}}
	facts := adoptWrite{"facts", func(s AdoptStore) error {
		return update(s, func(a *AdoptState) {
			a.Step, a.Peers, a.Counts = 5, []string{"185.12.64.7", "2a01:4f8::7"}, map[string]int64{"tenants": 2}
		})
	}, true, wantVerdict{action: AdoptRevert, open: true}}

	finishAdopted := wantVerdict{action: AdoptFinish, result: "adopted", open: true}
	finishReverted := wantVerdict{action: AdoptFinish, result: "reverted", open: true}
	forward := []adoptWrite{begin, stop, facts,
		{"commit", func(s AdoptStore) error {
			return update(s, func(a *AdoptState) { a.Result, a.Step = hostlock.AdoptAdopted, 11 })
		}, true, finishAdopted},
		{"remove_after", func(s AdoptStore) error {
			return update(s, func(a *AdoptState) { a.RemoveAfter, a.Step = adoptT3, 12 })
		}, false, finishAdopted},
		{"finished", func(s AdoptStore) error {
			return update(s, func(a *AdoptState) { a.FinishedAt = adoptT2 })
		}, false, wantVerdict{action: AdoptNothing}},
	}
	back := []adoptWrite{begin, stop,
		{"reverted", func(s AdoptStore) error {
			return update(s, func(a *AdoptState) { a.Result, a.Code = hostlock.AdoptReverted, "deadline" })
		}, true, finishReverted},
		{"finished", func(s AdoptStore) error {
			return update(s, func(a *AdoptState) { a.FinishedAt = adoptT2 })
		}, false, wantVerdict{action: AdoptNothing}},
	}

	for name, run := range map[string][]adoptWrite{"forward": forward, "back": back} {
		for cut := range run {
			t.Run(name+"/"+run[cut].name, func(t *testing.T) {
				s := adoptTestStore(t)
				before := adoptWrite{rule: false, want: wantVerdict{action: AdoptNothing}}
				for _, w := range run[:cut] {
					if err := w.do(s); err != nil {
						t.Fatalf("%s: %v", w.name, err)
					}
					checkVerdict(t, s, w.rule, w.want)
					before = w
				}
				held := adoptBytes(t, s)
				killed := s
				killed.beforeRename = func(string) error { return errors.New("killed") }
				if err := run[cut].do(killed); err == nil {
					t.Fatal("the cut write said it went through")
				}
				// A real kill leaves the temporary file behind.
				if err := os.WriteFile(filepath.Join(s.Dir, ".adopt.json.0011.tmp"), []byte(`{"result":"adop`), 0o600); err != nil {
					t.Fatal(err)
				}
				if got := adoptBytes(t, s); got != held {
					t.Fatalf("a cut write changed the file: %q, was %q", got, held)
				}
				checkVerdict(t, s, before.rule, before.want)
				for _, w := range run[cut:] {
					if err := w.do(s); err != nil {
						t.Fatalf("after the cut, %s: %v", w.name, err)
					}
					checkVerdict(t, s, w.rule, w.want)
				}
			})
		}
	}
}

// TestAdoptDeadlineAndCommitF10 has both orders: whoever writes its result first ends the run, and the other one is refused and changes
// nothing. Mutation: dropping the frozen check of Update lets the second write turn the end round.
func TestAdoptDeadlineAndCommitF10(t *testing.T) {
	commit := func(a *AdoptState) { a.Result = hostlock.AdoptAdopted }
	deadline := func(a *AdoptState) { a.Result, a.Code = hostlock.AdoptReverted, "deadline" }
	for name, c := range map[string]struct {
		first, second func(*AdoptState)
		end           string
	}{
		"commit first":   {commit, deadline, hostlock.AdoptAdopted},
		"deadline first": {deadline, commit, hostlock.AdoptReverted},
	} {
		t.Run(name, func(t *testing.T) {
			s := adoptTestStore(t)
			if err := s.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
				t.Fatal(err)
			}
			if err := update(s, func(a *AdoptState) { a.StoppedAt = adoptT1 }); err != nil {
				t.Fatal(err)
			}
			checkTurnsOnce(t, s, c.first, c.second, c.end)
		})
	}
}

// checkTurnsOnce starts the second write while the first holds the file in its change function. It must wait, and then be refused.
// Mutation: reading the file before the lock is taken lets the second write go through in the middle, and the first then overwrites it.
func checkTurnsOnce(t *testing.T, s AdoptStore, first, second func(*AdoptState), end string) {
	t.Helper()
	done := make(chan error, 1)
	err := update(s, func(a *AdoptState) {
		go func() { done <- update(s, second) }()
		// The second write is given a while to end, which it must not: nothing but the first write's return lets it.
		if testwait.Holds(300*time.Millisecond, 10*time.Millisecond, func() bool { return len(done) > 0 }) {
			t.Error("the second write did not wait for the first")
		}
		first(a)
	})
	if err != nil {
		t.Fatalf("the first write: %v", err)
	}
	held := adoptBytes(t, s)
	if err := <-done; !errors.Is(err, ErrAdoptDecided) {
		t.Fatalf("the second write: %v, want ErrAdoptDecided", err)
	}
	if err := update(s, second); !errors.Is(err, ErrAdoptDecided) {
		t.Fatalf("tried again: %v, want ErrAdoptDecided", err)
	}
	if got := adoptBytes(t, s); got != held {
		t.Errorf("a refused write changed the file: %q", got)
	}
	checkVerdict(t, s, true, wantVerdict{action: AdoptFinish, result: end, open: true})
}

// TestAdoptWriterKeepsWhatTheTableRestsOn: each refused change leaves the file as it was. Mutation: dropping one rule of Update or of the
// check before a write fails its row.
func TestAdoptWriterKeepsWhatTheTableRestsOn(t *testing.T) {
	ctx := context.Background()
	s := adoptTestStore(t)
	if err := update(s, func(*AdoptState) {}); !errors.Is(err, ErrAdoptNoState) {
		t.Errorf("an update with no file: %v", err)
	}
	early := newAdoptRun("r1")
	early.StoppedAt = adoptT1
	if err := s.Begin(ctx, early, false); err == nil {
		t.Error("a new run that claims a stop was taken")
	}
	if err := s.Begin(ctx, newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	if err := update(s, func(a *AdoptState) {
		a.StoppedAt, a.Peers, a.Counts, a.Drift = adoptT1, []string{"185.12.64.7"}, map[string]int64{"tenants": 2}, []string{"ctrlz_admin bundle_requests - INSERT"}
	}); err != nil {
		t.Fatal(err)
	}
	refused := func(name string, change func(*AdoptState)) {
		t.Helper()
		held := adoptBytes(t, s)
		if err := update(s, change); err == nil {
			t.Errorf("%s: taken", name)
		}
		if adoptBytes(t, s) != held {
			t.Errorf("%s: the file changed", name)
		}
	}
	refused("another run", func(a *AdoptState) { a.Run = "r2" })
	refused("another start", func(a *AdoptState) { a.StartedAt = adoptT1 })
	refused("the stop taken back", func(a *AdoptState) { a.StoppedAt = "" })
	refused("an unknown result", func(a *AdoptState) { a.Result = "committed" })
	refused("a finished run with no result", func(a *AdoptState) { a.FinishedAt = adoptT2 })
	refused("a time that is none", func(a *AdoptState) { a.RemoveAfter = "in a week" })
	refused("an error text for a code", func(a *AdoptState) { a.Code = "permission denied for 10.0.0.1" })
	refused("a peer with a port", func(a *AdoptState) { a.Peers = []string{"185.12.64.7:40000"} })
	refused("a hash that is none", func(a *AdoptState) { a.SchemaSHA256 = "postgres://u:p@h/db" })
	refused("a count below zero", func(a *AdoptState) { a.Counts["tenants"] = -1 })
	refused("a line end in a text", func(a *AdoptState) { a.HubPin = "x\nresult" })
	refused("a file over the limit", func(a *AdoptState) {
		a.Drift = make([]string, 4000)
		for i := range a.Drift {
			a.Drift[i] = strings.Repeat("a", 500)
		}
	})
	if err := s.Begin(ctx, newAdoptRun("r2"), false); !errors.Is(err, hostlock.ErrAdoptOpen) {
		t.Errorf("a second run over an open one: %v", err)
	}

	if err := update(s, func(a *AdoptState) { a.Result = hostlock.AdoptAdopted }); err != nil {
		t.Fatal(err)
	}
	refused("the result taken back", func(a *AdoptState) { a.Result = "" })
	refused("a code after the result", func(a *AdoptState) { a.Code = "late" })
	refused("other peers after the result", func(a *AdoptState) { a.Peers = nil })
	refused("other counts after the result", func(a *AdoptState) { a.Counts["tenants"] = 3 })
	if err := update(s, func(a *AdoptState) { a.Step, a.RemoveAfter, a.NotePending, a.FinishedAt = 12, adoptT3, true, adoptT2 }); err != nil {
		t.Fatalf("the finish: %v", err)
	}
	refused("another finished time", func(a *AdoptState) { a.FinishedAt = adoptT3 })
	refused("reopened", func(a *AdoptState) { a.FinishedAt = "" })
	if err := update(s, func(a *AdoptState) { a.NotePending, a.RemovedAt = false, adoptT3 }); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if err := s.Begin(ctx, newAdoptRun("r2"), false); !errors.Is(err, ErrAlreadyAdopted) {
		t.Errorf("a run after a success: %v", err)
	}
	st := s.Load().State
	if st.Result != "adopted" || st.RemovedAt != adoptT3 || st.Counts["tenants"] != 2 || st.NotePending {
		t.Errorf("the record: %+v", st)
	}
}

// TestAdoptNewRunKeepsTheEarlierOne: after a way back a new run starts, the old record stays beside it, and a Begin that is cut leaves
// adopt.json in place. Mutation: renaming the old file away before the new one is written leaves no adopt.json after the cut.
func TestAdoptNewRunKeepsTheEarlierOne(t *testing.T) {
	ctx := context.Background()
	s := adoptTestStore(t)
	if err := s.Begin(ctx, newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	if err := update(s, func(a *AdoptState) { a.Result, a.FinishedAt = hostlock.AdoptReverted, adoptT2 }); err != nil {
		t.Fatal(err)
	}
	first := adoptBytes(t, s)
	killed := s
	killed.beforeRename = func(string) error { return errors.New("killed") }
	if err := killed.Begin(ctx, newAdoptRun("r2"), false); err == nil {
		t.Fatal("the cut Begin said it went through")
	}
	if adoptBytes(t, s) != first {
		t.Fatal("the cut Begin lost the earlier record")
	}
	if err := s.Begin(ctx, newAdoptRun("r2"), false); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(filepath.Join(s.Dir, "adopt-20261224T012000Z.json"))
	if err != nil || string(kept) != first {
		t.Fatalf("the earlier record: %q, %v", kept, err)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "adopt-20261224T012000Z-2.json")); err == nil {
		t.Error("the repeated Begin kept the same record twice")
	}
	// Another run with the same start second does not overwrite the first copy.
	if err := update(s, func(a *AdoptState) { a.Result, a.FinishedAt = hostlock.AdoptReverted, adoptT2 }); err != nil {
		t.Fatal(err)
	}
	second := adoptBytes(t, s)
	if err := s.Begin(ctx, newAdoptRun("r3"), false); err != nil {
		t.Fatal(err)
	}
	kept, err = os.ReadFile(filepath.Join(s.Dir, "adopt-20261224T012000Z-2.json"))
	if err != nil || string(kept) != second {
		t.Fatalf("the second record: %q, %v", kept, err)
	}
}

// A file lost while the boot rule stands is a run half way through (F19): a new run over it would have no stopped_at, and its way back would
// move nothing and open the gate. Mutation: Begin without its look at the boot rule.
func TestAdoptNoNewRunOverABootRule(t *testing.T) {
	ctx := context.Background()
	s := adoptTestStore(t)
	if err := s.Begin(ctx, newAdoptRun("r1"), true); !errors.Is(err, ErrAdoptRunOpen) {
		t.Fatalf("Begin with no file and a boot rule: %v", err)
	}
	if got := adoptBytes(t, s); got != "" {
		t.Fatalf("a refused Begin wrote %q", got)
	}
	// A finished run whose rule was left behind closes nothing by the table, and a run that went back is tried again.
	if err := s.Begin(ctx, newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	if err := update(s, func(a *AdoptState) { a.Result, a.FinishedAt = hostlock.AdoptReverted, adoptT2 }); err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(ctx, newAdoptRun("r2"), true); err != nil {
		t.Fatalf("after a finished run: %v", err)
	}
}

// TestAdoptSalvageIsForTheWayBackAlone: a lost file is written over only with the boot rule and only as reverted. Mutation: dropping the
// boot rule check writes over a damaged file of a finished adoption, and the next command reads "reverted".
func TestAdoptSalvageIsForTheWayBackAlone(t *testing.T) {
	ctx := context.Background()
	s := adoptTestStore(t)
	lost := newAdoptRun("r9")
	lost.Result, lost.Code = hostlock.AdoptReverted, "state_lost"
	if err := s.Salvage(ctx, lost, false); err == nil {
		t.Error("salvaged with no file and no boot rule")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const broken = `{"run":"r1","result":"adop`
	if err := os.WriteFile(s.Path(), []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := update(s, func(*AdoptState) {}); !errors.Is(err, ErrAdoptDamaged) {
		t.Errorf("an update of a damaged file: %v", err)
	}
	if err := s.Begin(ctx, newAdoptRun("r2"), false); !errors.Is(err, hostlock.ErrAdoptOpen) {
		t.Errorf("a new run over a damaged file: %v", err)
	}
	if err := s.Salvage(ctx, lost, false); err == nil || adoptBytes(t, s) != broken {
		t.Fatal("a damaged file was written over with no boot rule")
	}
	commit := lost
	commit.Result = hostlock.AdoptAdopted
	if err := s.Salvage(ctx, commit, true); err == nil {
		t.Error("salvage wrote a commit")
	}
	if err := s.Salvage(ctx, lost, true); err != nil {
		t.Fatal(err)
	}
	checkVerdict(t, s, true, wantVerdict{action: AdoptFinish, result: "reverted", open: true})
	if kept, err := os.ReadFile(filepath.Join(s.Dir, "adopt-damaged.json")); err != nil || string(kept) != broken {
		t.Errorf("the damaged file was not kept: %q, %v", kept, err)
	}
	held := adoptBytes(t, s)
	if err := s.Salvage(ctx, lost, true); err == nil || adoptBytes(t, s) != held {
		t.Error("salvage wrote over a file that reads")
	}
}

// A full disk after the gate closed, with the old stack untouched: the way back moves nothing, so it frees nothing, and the gate opens only
// on the written result. The room that Begin puts by goes to that write and neither to a forward write nor to the commit. Mutations: no
// room put by; no second try; a forward write or the commit taking the room, which leaves the way back none; the room kept after it.
func TestAdoptWayBackWritesItsResultOnAFullDisk(t *testing.T) {
	s := adoptTestStore(t)
	if err := s.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	reserve := filepath.Join(s.Dir, adoptReserveFile)
	room := func() int64 {
		t.Helper()
		fi, err := os.Stat(reserve)
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	if room() != adoptReserveBytes {
		t.Fatalf("%d bytes are put by", room())
	}
	// The disk has no room while the reserve holds it.
	full := s
	full.beforeRename = func(string) error {
		if room() > 0 {
			return errNoSpace
		}
		return nil
	}
	held := adoptBytes(t, s)
	for name, change := range map[string]func(*AdoptState){
		"stopped_at": func(a *AdoptState) { a.StoppedAt = adoptT1 },
		"the commit": func(a *AdoptState) { a.Result = hostlock.AdoptAdopted },
	} {
		if err := update(full, change); !errors.Is(err, errNoSpace) {
			t.Errorf("%s: %v", name, err)
		}
		if room() == 0 || adoptBytes(t, s) != held {
			t.Fatalf("%s took the room of the way back", name)
		}
	}
	if err := update(full, func(a *AdoptState) { a.Result = hostlock.AdoptReverted }); err != nil {
		t.Fatalf("the way back: %v", err)
	}
	checkVerdict(t, s, true, wantVerdict{action: AdoptFinish, result: "reverted", open: true})
	if room() != 0 {
		t.Error("the room was not given back")
	}
}

// A disk that fills after the commit: the run stays open until finished_at is written, so that write gets the room too. Mutation: the room
// for a `reverted` result alone.
func TestAdoptFinishOfAnAdoptedRunOnAFullDisk(t *testing.T) {
	s := adoptTestStore(t)
	if err := s.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	if err := update(s, func(a *AdoptState) { a.Result = hostlock.AdoptAdopted }); err != nil {
		t.Fatal(err)
	}
	reserve := filepath.Join(s.Dir, adoptReserveFile)
	full := s
	full.beforeRename = func(string) error {
		if _, err := os.Stat(reserve); err == nil {
			return errNoSpace
		}
		return nil
	}
	if err := update(full, func(a *AdoptState) { a.FinishedAt = adoptT2 }); err != nil {
		t.Fatalf("the finish: %v", err)
	}
	checkVerdict(t, s, false, wantVerdict{action: AdoptNothing})
}

// Two faults at once: adopt.json is damaged and the disk is full, or the copy fails for another reason. The copy of the damaged bytes must
// not stand in the way of the record, on which the gate opens. Mutations: Salvage returning on the copy's error; no room for the copy; a
// lost copy that is not said.
func TestAdoptSalvageIsNotHeldUpByItsCopy(t *testing.T) {
	const broken = `{"run":"r1","sta`
	lost := newAdoptRun("r1")
	lost.Result, lost.Code = hostlock.AdoptReverted, "deadline"
	for name, c := range map[string]struct {
		freed bool
	}{"a full disk": {freed: true}, "a copy that always fails": {}} {
		t.Run(name, func(t *testing.T) {
			s := adoptTestStore(t)
			if err := s.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.Path(), []byte(broken), 0o600); err != nil {
				t.Fatal(err)
			}
			reserve := filepath.Join(s.Dir, adoptReserveFile)
			noRoom := func(string) error {
				if _, err := os.Stat(reserve); err == nil {
					return errNoSpace
				}
				return nil
			}
			bad := s
			bad.beforeRename, bad.beforeCopy = noRoom, noRoom
			if !c.freed {
				bad.beforeCopy = func(string) error { return errNoSpace }
			}
			err := bad.Salvage(context.Background(), lost, true)
			kept, readErr := os.ReadFile(filepath.Join(s.Dir, "adopt-damaged.json"))
			if c.freed && (err != nil || string(kept) != broken) {
				t.Fatalf("salvage: %v, the copy: %q, %v", err, kept, readErr)
			}
			if !c.freed && (!errors.Is(err, ErrAdoptCopyLost) || !errors.Is(err, errNoSpace)) {
				t.Fatalf("a lost copy: %v", err)
			}
			checkVerdict(t, s, true, wantVerdict{action: AdoptFinish, result: "reverted", open: true})
		})
	}
}

// The room goes with the run, whichever way it ended.
func TestAdoptReserveGoesWithTheFinish(t *testing.T) {
	for _, result := range []string{hostlock.AdoptAdopted, hostlock.AdoptReverted} {
		s := adoptTestStore(t)
		if err := s.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
			t.Fatal(err)
		}
		if err := update(s, func(a *AdoptState) { a.Result = result }); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(s.Dir, adoptReserveFile)); err != nil {
			t.Fatalf("%s: the room went before the finish: %v", result, err)
		}
		if err := update(s, func(a *AdoptState) { a.FinishedAt = adoptT2 }); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(s.Dir, adoptReserveFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the room is still put by: %v", result, err)
		}
	}
}

// The store's place and the place the lock reads are one.
func TestAdoptStateLiesBesideRestoreJSON(t *testing.T) {
	if path.Dir(hostlock.DefaultRestorePath) != DefaultAdoptDir {
		t.Fatalf("adopt.json in %s, restore.json is %s", DefaultAdoptDir, hostlock.DefaultRestorePath)
	}
}
