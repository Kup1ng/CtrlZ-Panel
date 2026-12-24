package rehearse

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// The detail of a rehearsal passes the closed validator of ops_runs, with every kind of status in it, and the judge's clock moves only for a
// good one: a run row that is ok is what RehearsalDueAt measures from, so a not-built check must make the row failed.
func TestDetailPassesTheOpsRunValidator(t *testing.T) {
	for _, answers := range []map[int]error{nil, {3: ErrNotBuilt, 5: ErrPartial, 4: context.Canceled}} {
		rep, _ := Run(context.Background(), cfgFor(t, &fakeRig{answers: answers}))
		state := opsrec.StateOK
		if !rep.Good {
			state = opsrec.StateFailed
		}
		b, err := json.Marshal(opsrec.Record{V: 1, Run: &opsrec.Run{ID: "11111111-2222-4333-8444-555555555555", Kind: opsrec.KindRehearsal, State: state,
			StartedAt: rep.Started, FinishedAt: rep.Finished, Version: rep.Release, Detail: rep.Detail()}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := opsrec.Decode(bytes.NewReader(b)); err != nil {
			t.Fatalf("good=%v: %v\n%s", rep.Good, err, b)
		}
		if (answers == nil) != (state == opsrec.StateOK) {
			t.Fatalf("state %s for answers %v", state, answers)
		}
	}
}
