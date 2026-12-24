package certcheck_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The vectors of p6-ops 11.3 `cert-choice`. Each one is a case where two callers that sort or filter their rows in their
// own way would otherwise disagree; Choose must give one answer for all of them.

func chooseRows(t *testing.T, c *ca, host string, lives ...time.Duration) []certcheck.Row {
	t.Helper()
	var rows []certcheck.Row
	for _, l := range lives {
		chain, _ := c.issue(t, leafSpec{names: []string{host}, after: l})
		rows = append(rows, certcheck.Row{ID: uuid.Must(uuid.NewV7()), State: "active", ChainPEM: chain})
	}
	return rows
}

func TestChooseGivesOneAnswerForEveryRowOrder(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	rows := chooseRows(t, c, "panel.example.ir", 20*24*time.Hour, 80*24*time.Hour, 80*24*time.Hour, 50*24*time.Hour)
	// Rows 1 and 2 tie on not_after only if the clock of the test did not move between the two issues; make the tie exact
	// by reusing one chain under two ids.
	rows[2].ChainPEM = rows[1].ChainPEM
	want := rows[2].ID // the newer id of the tie
	perms := [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {1, 3, 0, 2}, {2, 0, 3, 1}}
	for _, p := range perms {
		var in []certcheck.Row
		for _, i := range p {
			in = append(in, rows[i])
		}
		got, _, ok := certcheck.Choose(in, certcheck.Panel, scope, now, o)
		if !ok || got.ID != want {
			t.Fatalf("order %v: got %v ok %v, want the newest id of the longest tie %v", p, got.ID, ok, want)
		}
	}
}

func TestChooseNeverPicksARowBeforeItsNotBefore(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	rows := chooseRows(t, c, "panel.example.ir", 40*24*time.Hour)
	if _, _, ok := certcheck.Choose(rows, certcheck.Panel, scope, now, o); !ok {
		t.Fatal("the row must be chosen once it is valid")
	}
	// issue() starts a leaf an hour before `now`: two hours earlier it is not valid yet, and a clock that stepped back must
	// not make the row look good.
	if _, _, ok := certcheck.Choose(rows, certcheck.Panel, scope, now.Add(-2*time.Hour), o); ok {
		t.Fatal("a row with a future not_before was chosen")
	}
}

func TestChooseAmongOnlyRevokedRowsTakesTheLongest(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	rows := chooseRows(t, c, "panel.example.ir", 20*24*time.Hour, 70*24*time.Hour)
	rows[0].Revoked, rows[1].Revoked = true, true
	got, _, ok := certcheck.Choose(rows, certcheck.Panel, scope, now, o)
	if !ok || got.ID != rows[1].ID {
		t.Fatalf("with every row revoked the last resort is the one that ends last: got %v ok %v", got.ID, ok)
	}
}

func TestChooseAnUnrevokedShortRowBeatsARevokedLongOne(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	rows := chooseRows(t, c, "panel.example.ir", 10*24*time.Hour, 80*24*time.Hour)
	rows[1].Revoked = true
	got, _, _ := certcheck.Choose(rows, certcheck.Panel, scope, now, o)
	if got.ID != rows[0].ID {
		t.Fatal("a row that is being revoked must give way to any other valid row, however short")
	}
}

// The owner's choice (p6-ops 5.11 item 3): the marked row wins over every other, whichever ends later, so no renewal replaces
// it. Catches: the mark ignored, or honoured only while the marked row ends last.
func TestChooseTheOwnersRowOverALaterAndAShorterOne(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	rows := chooseRows(t, c, "panel.example.ir", 90*24*time.Hour, 30*24*time.Hour, 10*24*time.Hour)
	for n := range rows {
		marked := append([]certcheck.Row(nil), rows...)
		marked[n].Preferred = true
		got, _, ok := certcheck.Choose(marked, certcheck.Panel, scope, now, o)
		if !ok || got.ID != rows[n].ID {
			t.Errorf("the mark on row %d: got %v ok %v", n, got.ID, ok)
		}
	}
}

// The choice gives way only in the last ChoiceEnds, and only to a row that ends later. Catches: a host left on a chosen
// certificate until it has expired, the takeover coming early, and a shorter row taking over near the end.
func TestChooseTheOwnersRowGivesWayNearItsEnd(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	rows := chooseRows(t, c, "panel.example.ir", 90*24*time.Hour, 10*24*time.Hour, 5*24*time.Hour)
	rows[1].Preferred = true
	end := now.Add(10 * 24 * time.Hour)
	for _, v := range []struct {
		at   time.Time
		want uuid.UUID
	}{{end.Add(-certcheck.ChoiceEnds - time.Minute), rows[1].ID}, {end.Add(-certcheck.ChoiceEnds), rows[0].ID}} {
		if got, _, ok := certcheck.Choose(rows, certcheck.Panel, scope, v.at, o); !ok || got.ID != v.want {
			t.Errorf("at %v: got %v ok %v, want %v", v.at, got.ID, ok, v.want)
		}
	}
	// With nothing that ends later the choice holds to its end.
	alone := []certcheck.Row{rows[1], rows[2]}
	alone[1].Preferred = false
	if got, _, ok := certcheck.Choose(alone, certcheck.Panel, scope, end.Add(-time.Hour), o); !ok || got.ID != rows[1].ID {
		t.Errorf("no later row: got %v ok %v", got.ID, ok)
	}
}

// A mark on a row that does not pass is ignored: a revoked, a retired or another host's row never leaves the host without the
// certificate that does pass. Catches: the mark taken before the checks.
func TestChooseIgnoresAMarkOnARowThatDoesNotPass(t *testing.T) {
	c := newCA(t)
	scope := certcheck.Scope{Host: "panel.example.ir"}
	o := certcheck.Options{Roots: c.pool}
	good := chooseRows(t, c, "panel.example.ir", 60*24*time.Hour)[0]
	long := chooseRows(t, c, "panel.example.ir", 80*24*time.Hour)[0]
	revoked, retired := long, long
	revoked.Revoked = true
	retired.State = "retired"
	for name, marked := range map[string]certcheck.Row{
		"revoked": revoked, "retired": retired, "another host": chooseRows(t, c, "other.example.ir", 80*24*time.Hour)[0],
	} {
		marked.Preferred = true
		if got, _, ok := certcheck.Choose([]certcheck.Row{marked, good}, certcheck.Panel, scope, now, o); !ok || got.ID != good.ID {
			t.Errorf("%s: got %v ok %v, want the row that passes", name, got.ID, ok)
		}
	}
}
