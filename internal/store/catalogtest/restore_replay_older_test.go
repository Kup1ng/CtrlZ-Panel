package catalogtest_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	onetenant "github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// olderRelease is the newest migration of a release that has neither admin_phone_changes (0212) nor what an erasure row keeps of a
// sanction (0211): int-43 (TestNoMigrationIsAddedBelowAReleasedNumber of internal/migrate).
const olderRelease = 210

// newOlderSchemaLab is newReplayLab with the restored database migrated only up to olderRelease, which is what `restore full --release`
// leaves: that release's `migrate` ran, and this tool's scripts follow (p7-admin-ops 9.6 step 4).
func newOlderSchemaLab(t *testing.T) *replayLab {
	t.Helper()
	c := testpg.Need(t, cluster)
	live := newHarness(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := migrate.UpTo(ctx, db, olderRelease); err != nil {
		t.Fatal(err)
	}
	super, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { super.Close(context.Background()) })
	if err := catalogtest.SeedGlobal(ctx, super); err != nil {
		t.Fatalf("seed global: %v", err)
	}
	for _, ids := range []catalogtest.SeedIDs{live.A, live.B} {
		if err := catalogtest.SeedTenantOnOlderSchema(ctx, super, ids); err != nil {
			t.Fatalf("seed tenant %d: %v", ids.Index, err)
		}
	}
	l := &replayLab{live: live, old: &harness{t: t, ctx: ctx, fx: live.fx, db: d, super: super, A: live.A, B: live.B}}
	// As in newReplayLab: the seeded erasure record is no real account's, and the seeded rows take the ids of the newest database.
	l.execLive("DELETE FROM ctrlz.account_erasures")
	l.execOld("DELETE FROM ctrlz.account_erasures")
	l.alignRowIDs()
	return l
}

// J45-sec3-1: the host tool of a newer release replays into the schema of the release a restore runs under. Both accounts are being
// deleted in the newest database. The run must finish, and since that schema has nowhere to keep what a deletion ended, it names A, and
// only A, when an undo would bring A back with less than it had: the newest database recorded a sanction that the deletion ended (both
// modes), or A differs and --closing-only would have it come back suspended. B has neither. The host's undo then works on that schema too.
//
// The newest database also has a node column that the restored schema lacks, as nodes.panel_source_ip (0180) is for a release at 178 or 179,
// and one node that really differs: the run lists that node alone (S46r4-2).
//
// Mutations: a plain statement that names admin_phone_changes or a kept column (the replay or the undo fails); the fact dropped with no
// line about it; a line for the other account; a node row compared over columns that one side lacks.
func TestRestoreReplayOnTheSchemaOfAnOlderRelease(t *testing.T) {
	for _, c := range []struct {
		name       string
		closing    bool
		sanctioned bool // the deletion ended a suspension and holds, and its erasure row in the newest database says so
		named      bool
	}{
		{"normal, a sanction ended by the deletion", false, true, true},
		{"closing only, a sanction ended by the deletion", true, true, true},
		{"normal, a new password", false, false, false},
		{"closing only, a new password", true, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newOlderSchemaLab(t)
			l.execLive("DELETE FROM ctrlz.restore_phones")
			l.execOld("DELETE FROM ctrlz.restore_phones")
			l.execLive("ALTER TABLE ctrlz.nodes ADD COLUMN newer_than_the_release text")
			// The two databases were seeded apart, so the time a node was made at differs; in a real pair it is one row.
			const unchanged, renamed = "00000000-0000-7000-8000-0000000000c1", "00000000-0000-7000-8000-0000000000c2"
			for _, id := range []string{unchanged, renamed} {
				var at time.Time
				if err := l.live.super.QueryRow(l.live.ctx, "SELECT created_at FROM ctrlz.nodes WHERE id = $1", id).Scan(&at); err != nil {
					t.Fatal(err)
				}
				l.execOld("UPDATE ctrlz.nodes SET created_at = $2 WHERE id = $1", id, at)
			}
			l.execLive("UPDATE ctrlz.nodes SET name = 'renamed later' WHERE id = $1", renamed)
			a, b := l.old.A.Tenant.String(), l.old.B.Tenant.String()
			held := []uuid.UUID{}
			if c.sanctioned {
				l.execOld("UPDATE ctrlz.tenants SET status = 'suspended', admin_hold = true WHERE id = $1", l.old.A.Tenant)
				l.execOld("UPDATE ctrlz.endpoints SET admin_hold = true WHERE id = $1", l.old.A.Endpoint)
				held = append(held, l.live.A.Endpoint)
			} else {
				l.execLive("UPDATE ctrlz.users SET password_hash = 'argon2id$later' WHERE id = $1", l.live.A.User)
			}
			for _, id := range []uuid.UUID{l.live.A.Tenant, l.live.B.Tenant} {
				l.execLive("UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1", id)
			}
			l.execLive(`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, was_suspended, was_held, held_endpoint_ids)
 VALUES ($1, 'admin', true, $2, $2, $3)`, l.live.A.Tenant, c.sanctioned, held)
			l.execLive("INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)", l.live.B.Tenant)

			rep := l.replay(facts.Options{ClosingOnly: c.closing})

			var nodes []string
			for _, d := range rep.Diffs {
				if strings.HasPrefix(d, "node ") {
					nodes = append(nodes, d)
				}
			}
			if len(nodes) != 1 || !strings.HasPrefix(nodes[0], "node "+renamed+" ") {
				t.Errorf("nodes listed as different: %q, want %s alone", nodes, renamed)
			}

			var said []string
			for _, n := range rep.Counts {
				if n.Rule == "erasure_unmarked" {
					said = append(said, n.Why)
				}
			}
			if c.named {
				if len(said) != 1 || !strings.Contains(said[0], "tenant "+a+":") {
					t.Errorf("the run says %q, want one line for A (%s)", said, a)
				}
			} else if len(said) != 0 {
				t.Errorf("the run says %q of an account that had nothing to keep", said)
			}
			status := func(id string) string { return "SELECT status FROM ctrlz.tenants WHERE id = '" + id + "'" }
			for _, id := range []string{a, b} {
				if got := l.old.str(status(id)); got != "deleting" {
					t.Errorf("tenant %s after the replay: %s, want deleting", id, got)
				}
			}

			script, err := onetenant.CopyScript(onetenant.Spec{Tenant: l.old.A.Tenant, Mode: onetenant.ModeUndoWindow, UndoErasure: true})
			if err != nil {
				t.Fatal(err)
			}
			out, err := psqlIn{db: l.old.db.Name}.RunScript(l.old.ctx, script)
			if err != nil {
				t.Fatalf("the host's undo on the older schema: %v", err)
			}
			undo, err := onetenant.ParseReport(out)
			if err != nil {
				t.Fatal(err)
			}
			if !undo.NoFacts || undo.Kept {
				t.Errorf("the undo's report: %s", fmt.Sprintf("no facts %v, kept %v; want true, false", undo.NoFacts, undo.Kept))
			}
			if got := l.old.str(status(a)); got != "active" {
				t.Errorf("A brought back on the host: %s, want active", got)
			}
			if got := l.old.str(status(b)); got != "deleting" {
				t.Errorf("the undo of A moved B to %s", got)
			}
		})
	}
}
