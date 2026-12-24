package catalogtest_test

import (
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// A replay that the database refuses names the table and the rule, or the guard, and leaves the restored database as it was. This is the
// real psql, the real replay and the block that internal/hostops/restore/facts puts around it: a fake cannot show what PostgreSQL gives
// for TABLE_NAME, CONSTRAINT_NAME and the context. The rules added here are ones nobody reviewed, which is the case the names are for.
// Mutations: without SET CONSTRAINTS the second case names nothing; a diagnosis that commits releases the claim.
func TestRestoreReplayNamesWhatRefusedIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		ddl  []string
		want facts.Refused
	}{
		{
			"a check of a table",
			[]string{"ALTER TABLE ctrlz.ip_claims ADD CONSTRAINT refuse_test CHECK (state <> 'released') NOT VALID"},
			facts.Refused{State: "23514", Table: "ip_claims", Rule: "refuse_test"},
		},
		{
			"a guard that speaks at commit",
			[]string{
				"CREATE FUNCTION ctrlz.refuse_test() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state = 'released' THEN RAISE EXCEPTION 'no'; END IF; RETURN NULL; END $$",
				"CREATE CONSTRAINT TRIGGER refuse_test AFTER UPDATE ON ctrlz.ip_claims DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ctrlz.refuse_test()",
			},
			facts.Refused{State: "P0001", Guard: "refuse_test"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newReplayLab(t)
			// A's claim ends after the point, so the replay releases it, and the rule above refuses that. B has nothing to do with it.
			l.execLive("UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1", l.live.A.Claim)
			for _, q := range tc.ddl {
				l.execOld(q)
			}
			f, err := facts.Take(l.live.ctx, psqlIn{db: l.live.db.Name})
			if err != nil {
				t.Fatal(err)
			}
			_, err = facts.Replay(l.old.ctx, psqlIn{db: l.old.db.Name}, f, facts.Options{})
			var r *facts.Refused
			if !errors.As(err, &r) {
				t.Fatalf("the replay gave no refusal: %v", err)
			}
			if *r != tc.want {
				t.Errorf("got %+v, want %+v", *r, tc.want)
			}
			for _, claim := range []string{l.old.A.Claim.String(), l.old.B.Claim.String()} {
				if got := l.claimState(l.old, claim); got != "active" {
					t.Errorf("a claim of the restored database changed by a replay that failed: %s", got)
				}
			}
		})
	}
}
