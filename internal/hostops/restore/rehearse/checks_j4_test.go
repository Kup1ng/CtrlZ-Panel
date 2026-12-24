package rehearse

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// The bare-machine forms of check 5 (J4, p7-admin-ops 9.13 item 20): the facts come from a recovery to the end of the copy's WAL, which check 2 runs first in
// the rehearsal's own directory and container, and are replayed into the target's recovery as the live form replays the live ones.

const j4Hash = "ab"

func h64(c string) string { return strings.Repeat(c, 32) }

// j4Rows is the facts text of an audit_log with the given ids, every one with the hash h unless the id is listed in other.
func j4Rows(h string, other map[int64]string, ids ...int64) string {
	var sb strings.Builder
	sb.WriteString("schema|182\n")
	for _, id := range ids {
		hh := h
		if o, ok := other[id]; ok {
			hh = o
		}
		fmt.Fprintf(&sb, "audit_log|{\"id\":%d,\"entry_hash\":\"\\\\x%s\"}\n", id, hh)
	}
	return sb.String()
}

// tailRig is a RealRig on the fake runner whose Tail recovery and target recovery are stood in for by markers in the verb list, so the order is seen.
type tailRig struct {
	rig       *RealRig
	run       *fnRunner
	read      string // what the facts read answers
	head      string // the rehearsal's audit head after the target's recovery
	have      string // the rows above it after the replay
	tailFails bool
	tailPlan  restore.Plan
}

func newTailRig(t *testing.T) *tailRig {
	t.Helper()
	tr := &tailRig{tailPlan: restore.Plan{Timeline: 2}}
	rig, run := fnRig(t, func(verb, stdin string) (string, error) {
		if verb != "scratch-psql" {
			return "", nil
		}
		switch {
		case strings.Contains(stdin, "pg_attribute"):
			return "col|audit_log|id\ncol|audit_log|entry_hash\ncol|audit_log|at\n", nil
		case strings.Contains(stdin, "REPEATABLE READ"):
			return tr.read, nil
		case strings.Contains(stdin, "coalesce(max(id), 0)"):
			return tr.head, nil
		case strings.Contains(stdin, "WHERE id > "):
			return tr.have, nil
		}
		return "", nil
	})
	tr.rig, tr.run = rig, run
	rig.Plan = restore.Plan{Timeline: 2, Target: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	rig.Tail = &tr.tailPlan
	rig.recoverFn = func(_ context.Context, p restore.Plan) error {
		if p.Target.IsZero() {
			run.verbs = append(run.verbs, "RECOVER-tail")
			if tr.tailFails {
				return errors.New("the feeder failed")
			}
			return nil
		}
		run.verbs = append(run.verbs, "RECOVER-target")
		return nil
	}
	return tr
}

// check5 runs checks 2 and 5 as a rehearsal does.
func (tr *tailRig) check5(t *testing.T) (map[string]int, error) {
	t.Helper()
	if _, err := tr.rig.Check(context.Background(), 2); err != nil {
		t.Fatalf("check 2: %v", err)
	}
	return tr.rig.Check(context.Background(), 5)
}

// Check 2 of a bare machine recovers the end of the WAL first, in the same directory and container, reads the facts and removes it all before the target's
// recovery starts, and calls no verb of the live database. Mutation: a tail that is not removed fails the order; a tail that reads through the live `psql` verb
// shows in the list.
func TestBareCheck2RecoversTheEndOfTheWALFirstAndRemovesIt(t *testing.T) {
	tr := newTailRig(t)
	tr.read = j4Rows(j4Hash, nil, 4)
	if _, err := tr.rig.Check(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	want := "scratch-stop recover-stop feed-remove RECOVER-tail pg-image scratch-start scratch-psql scratch-psql scratch-stop recover-stop feed-remove " +
		"scratch-stop recover-stop feed-remove RECOVER-target pg-image scratch-start"
	if got := strings.Join(tr.run.verbs, " "); got != want {
		t.Fatalf("verbs\n got %s\nwant %s", got, want)
	}
	if tr.rig.tailFacts == nil || tr.rig.tailErr != nil {
		t.Errorf("the facts were not kept: %v", tr.rig.tailErr)
	}
	// A rig with no tail runs the target's recovery alone, as before.
	tr2 := newTailRig(t)
	tr2.rig.Tail = nil
	if _, err := tr2.rig.Check(context.Background(), 2); err != nil || strings.Contains(strings.Join(tr2.run.verbs, " "), "RECOVER-tail") {
		t.Errorf("%v %v", err, tr2.run.verbs)
	}
}

// A tail that fails is a finding of check 5 and not of check 2: the copy may not reach its own end while the target recovers. The same holds for a plan that
// could not be made. The server is removed whichever way the tail ends.
func TestATailThatFailsFailsCheck5AndNotCheck2(t *testing.T) {
	tr := newTailRig(t)
	tr.tailFails = true
	f, err := tr.check5(t)
	if err == nil || errors.Is(err, ErrPartial) || f["facts_from_tail"] != 0 {
		t.Fatalf("a failed tail: %v %v", f, err)
	}
	v := strings.Join(tr.run.verbs, " ")
	if !strings.Contains(v, "RECOVER-tail scratch-stop recover-stop feed-remove") || !strings.HasSuffix(v, "RECOVER-target pg-image scratch-start") {
		t.Errorf("the tail was not removed before the target: %s", v)
	}
	tr = newTailRig(t)
	tr.rig.Tail = nil
	tr.rig.TailErr = errors.New("no timeline")
	if _, err := tr.check5(t); err == nil || errors.Is(err, ErrPartial) || !strings.Contains(err.Error(), "no timeline") {
		t.Errorf("a plan that failed: %v", err)
	}
	if strings.Contains(strings.Join(tr.run.verbs, " "), "RECOVER-tail") {
		t.Error("a tail ran with no plan")
	}
}

// The facts of the tail judge the target: ok when every row above the restored head and the facts' head are held, failed when a row is missing, when the head
// of the facts has another hash, and when the target is the end and its head is held under another hash. Mutation: a replay judged only by the rows above the head
// passes the last case.
func TestBareCheck5ReplaysTheTailFactsAndHoldsTheirHead(t *testing.T) {
	good := j4Hash
	for _, c := range []struct {
		name, read, head, have string
		wantErr                bool
		rows                   int
	}{
		{"rows above the head are held", j4Rows(good, nil, 4, 6, 7), "head|5|" + h64("11"), "6|" + good + "\n7|" + good + "\n", false, 2},
		{"the target is the end and its head is held", j4Rows(good, nil, 7), "head|7|" + good, "", false, 0},
		{"a row is missing", j4Rows(good, nil, 4, 6, 7), "head|5|" + h64("11"), "6|" + good + "\n", true, 2},
		{"a row has another hash", j4Rows(good, nil, 4, 6, 7), "head|5|" + h64("11"), "6|" + good + "\n7|" + h64("cd") + "\n", true, 2},
		{"the facts hold the head with another hash", j4Rows(good, map[int64]string{5: h64("22")}, 4, 5, 6), "head|5|" + h64("11"), "6|" + good + "\n", true, 0},
		{"the target is the end and the head has another hash", j4Rows(good, map[int64]string{7: h64("22")}, 7), "head|7|" + good, "", true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := newTailRig(t)
			tr.read, tr.head, tr.have = c.read, c.head, c.have
			f, err := tr.check5(t)
			if (err != nil) != c.wantErr || errors.Is(err, ErrPartial) {
				t.Fatalf("%v %v", f, err)
			}
			if !c.wantErr && (f["facts_from_tail"] != 1 || f["head_held"] != 1 || f["replay_rows"] != c.rows) {
				t.Errorf("%v", f)
			}
			if tr.rig.facts == nil {
				t.Error("check 9 would have no facts")
			}
		})
	}
}

// Facts that cannot judge a target are partial (not a fault of the copy), and facts that contradict it are failed, in the live form and in the tail form alike
// (J4, 9.13 item 20). The restored head here is 5.
func TestCheck5PartialWhenTheFactsCannotReachTheRestoredHead(t *testing.T) {
	// The restore of line 9 was promoted at 12:00 and cut the audit ids 4 to 8; a target before it is on the branch it cut away, a target after it is on its timeline.
	cut := []catalog.Line{{N: 9, Kind: catalog.KindRestore, Time: "2026-12-01T12:00:00Z", Restore: &catalog.RestoreInfo{HeadID: 3, CutHeadID: 8, PromotedAt: "2026-12-01T12:00:00Z"}}}
	before, after := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
	own := map[int64]string{5: h64("11")}
	for _, c := range []struct {
		name    string
		read    string
		lines   []catalog.Line
		target  time.Time
		partial bool
		failed  bool
	}{
		{"no audit row", "schema|182\n", nil, time.Time{}, true, false},
		{"the lowest id is above the restored head", j4Rows(j4Hash, nil, 6, 7), nil, time.Time{}, true, false},
		{"the restored head is in a cut", j4Rows(j4Hash, nil, 4, 6, 7), cut, before, true, false},
		{"the head is in the range of a later restore and the facts hold it with another hash", j4Rows(j4Hash, map[int64]string{5: h64("22")}, 4, 5, 6), cut, before, true, false},
		{"the head is in the range of a later restore and the facts hold it with the same hash", j4Rows(j4Hash, own, 4, 5, 6), cut, before, false, false},
		{"the head is in the range of an earlier restore (the new timeline) with the same hash", j4Rows(j4Hash, own, 4, 5, 6), cut, after, false, false},
		{"the head is in the range of an earlier restore with another hash", j4Rows(j4Hash, map[int64]string{5: h64("22")}, 4, 5, 6), cut, after, false, true},
		{"the head is held with another hash outside a cut", j4Rows(j4Hash, map[int64]string{5: h64("22")}, 4, 5, 6), nil, time.Time{}, false, true},
		{"the end of the facts is below the head", j4Rows(j4Hash, nil, 2, 3), nil, time.Time{}, false, true},
		{"the facts reach and hold the head", j4Rows(j4Hash, nil, 4, 6), nil, time.Time{}, false, false},
	} {
		for _, form := range []string{"live", "tail"} {
			t.Run(c.name+"/"+form, func(t *testing.T) {
				tr := newTailRig(t)
				tr.read, tr.head, tr.have = c.read, "head|5|"+h64("11"), "6|"+j4Hash+"\n"
				tr.rig.Lines = c.lines
				tr.rig.Target = c.target
				var err error
				if form == "live" {
					tr.rig.Tail = nil
					tr.rig.Live = fakeLive{read: c.read}
					_, err = tr.rig.Check(context.Background(), 5)
				} else {
					_, err = tr.check5(t)
				}
				switch {
				case c.partial && errors.Is(err, ErrPartial) && Reason(err) == "":
					t.Errorf("a partial answer with no reason code: %v", err)
				case c.partial && !errors.Is(err, ErrPartial):
					t.Errorf("want partial, got %v", err)
				case c.failed && (err == nil || errors.Is(err, ErrPartial)):
					t.Errorf("want failed, got %v", err)
				case !c.partial && !c.failed && err != nil:
					t.Errorf("want ok, got %v", err)
				}
			})
		}
	}
}

// Check 9 of a bare machine restarts the log from the tail's facts that check 5 kept; a rig that has a tail source and no facts (5 did not get there) refuses.
func TestCheck9RestartsFromTheTailFacts(t *testing.T) {
	tr := newTailRig(t)
	tr.read, tr.head, tr.have = j4Rows(j4Hash, nil, 4, 6), "head|5|"+h64("11"), "6|"+j4Hash+"\n"
	if _, err := tr.check5(t); err != nil {
		t.Fatal(err)
	}
	if tr.rig.facts != tr.rig.tailFacts {
		t.Fatal("check 9 does not restart from the facts of the tail")
	}
	if out, err := tr.rig.restartLog(context.Background()); err != nil || out == nil {
		t.Fatalf("%v %v", out, err)
	}
	tr2 := newTailRig(t)
	if _, err := tr2.rig.restartLog(context.Background()); err == nil {
		t.Fatal("a rig with a tail and no facts restarted the log")
	}
	tr3 := newTailRig(t)
	tr3.rig.Tail, tr3.rig.TailErr = nil, errors.New("no timeline")
	if _, err := tr3.rig.restartLog(context.Background()); err == nil {
		t.Fatal("a rig with a failed plan and no facts restarted the log")
	}
}

// A rig is wired with one source of facts. Both is a mistake of the caller, and it is a failure and not a quiet choice of one.
func TestARigWithTwoFactsSourcesFailsCheck5(t *testing.T) {
	tr := newTailRig(t)
	tr.read = j4Rows(j4Hash, nil, 4)
	tr.rig.Live = fakeLive{read: tr.read}
	_, err := tr.check5(t)
	if err == nil || errors.Is(err, ErrPartial) || !strings.Contains(err.Error(), "two facts sources") {
		t.Fatalf("%v", err)
	}
}

// What a failed tail printed (a secret, a phone, a domain) is not in the error of check 5: the host keeps the exit code of a verb and nothing else, and the
// facts stay in memory.
func TestTheTailKeepsCanariesOutOfCheck5sError(t *testing.T) {
	canary := "CANARY-SECRET-7f3a +989121234567 canary-tenant.example.ir"
	tr := newTailRig(t)
	starts := 0
	rig, _ := fnRig(t, func(verb, _ string) (string, error) {
		if verb == "scratch-start" {
			starts++
		}
		// Only the tail's server (the first start) fails; the target's recovery of check 2 goes on.
		if starts == 1 && (verb == "scratch-start" || verb == "scratch-psql") {
			return canary, errors.New(canary)
		}
		return "", nil
	})
	rig.Tail = &tr.tailPlan
	rig.Plan = tr.rig.Plan
	rig.recoverFn = func(context.Context, restore.Plan) error { return nil }
	if _, err := rig.Check(context.Background(), 2); err != nil {
		t.Fatalf("check 2: %v", err)
	}
	_, err := rig.Check(context.Background(), 5)
	if err == nil {
		t.Fatal("a failed tail passed")
	}
	for _, c := range strings.Fields(canary) {
		if strings.Contains(err.Error(), c) {
			t.Errorf("%q is in the error of check 5", c)
		}
	}
}

// JN3-1, JN3-3: the old timeline of a restore holds audit rows above the newest head line it cut (CutHeadID), and the new timeline reuses those ids with other hashes. A
// target before the restore whose restored head lies there, and which the facts hold with another hash, is on a branch the newest chain does not have: partial, not a
// failed copy. The same holds when no head was cut (CutHeadID 0), and a head at or below the kept head, or a target after the restore, is judged as before.
// Mutation: bounding cutAt by CutHeadID (or skipping a restore with CutHeadID 0) makes the first two cases failed.
func TestCheck5HeadAboveTheCutHeadOfALaterRestoreIsPartial(t *testing.T) {
	before, after := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)
	restoreLine := func(headID, cutHeadID int64) []catalog.Line {
		return []catalog.Line{{N: 9, Kind: catalog.KindRestore, Time: "2026-12-01T12:00:00Z", Restore: &catalog.RestoreInfo{HeadID: headID, CutHeadID: cutHeadID, PromotedAt: "2026-12-01T12:00:00Z"}}}
	}
	for _, c := range []struct {
		name    string
		headID  int64 // the rehearsal's restored head
		lines   []catalog.Line
		target  time.Time
		partial bool
	}{
		{"above the cut head, target before the restore", 10, restoreLine(3, 8), before, true},
		{"no head was cut, target before the restore", 10, restoreLine(3, 0), before, true},
		{"above the cut head, target after the restore", 10, restoreLine(3, 8), after, false},
		{"at the head the restore kept", 3, restoreLine(3, 8), before, false},
	} {
		for _, form := range []string{"live", "tail"} {
			t.Run(c.name+"/"+form, func(t *testing.T) {
				tr := newTailRig(t)
				tr.read = j4Rows(j4Hash, map[int64]string{c.headID: h64("22")}, 2, c.headID, c.headID+1)
				tr.head, tr.have = fmt.Sprintf("head|%d|%s", c.headID, h64("11")), fmt.Sprintf("%d|%s\n", c.headID+1, j4Hash)
				tr.rig.Lines, tr.rig.Target = c.lines, c.target
				var err error
				if form == "live" {
					tr.rig.Tail = nil
					tr.rig.Live = fakeLive{read: tr.read}
					_, err = tr.rig.Check(context.Background(), 5)
				} else {
					_, err = tr.check5(t)
				}
				switch {
				case c.partial && (!errors.Is(err, ErrPartial) || Reason(err) != WhyCut):
					t.Errorf("want partial with reason cut, got %v", err)
				case !c.partial && (err == nil || errors.Is(err, ErrPartial)):
					t.Errorf("want failed, got %v", err)
				}
			})
		}
	}
}
