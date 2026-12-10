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
