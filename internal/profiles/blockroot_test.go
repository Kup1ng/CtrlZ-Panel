package profiles_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Every statement that stores a destination through a location makes the account's empty block root in its own transaction
// (p4b-proxy 6.5), and no other destination does. The writers of the services, of an import, of a copy between profiles and of
// the API all store through these six, so this is where a missed one would show.
func TestEveryWriterOfARedirectThroughALocationMakesTheAccountsBlockRoot(t *testing.T) {
	f := newFx(t)
	frankfurt := f.loc(t, "DE", "Frankfurt")
	through := []store.Target{{Kind: "location", LocationID: frankfurt}, {Kind: "auto"}, {Kind: "random"}}
	own := []store.Target{{Kind: "ip", IPv4: "203.0.113.7"}, {Kind: "host", Host: "proxy.example.test"}}

	rule := func(tg store.Target) []store.NewRule {
		return []store.NewRule{{Key: "root.test", MatchKind: "domain", Action: "redirect", Target: tg, Enabled: true}}
	}
	// prepare makes the row that an update then rewrites, with a destination that needs no root.
	prepareRule := func(tx store.Tx, w store.ProfileWrite) (uuid.UUID, error) {
		ids, _, err := tx.RulesInsert(w, []store.NewRule{{Key: "root.test", MatchKind: "domain", Action: "block", Enabled: true}})
		if err != nil || len(ids) != 1 {
			return uuid.Nil, errors.Join(err, errors.New("the rule to rewrite was not made"))
		}
		return ids[0], nil
	}
	writers := map[string]func(tx store.Tx, w store.ProfileWrite, tg store.Target) error{
		"RulesInsert": func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			_, _, err := tx.RulesInsert(w, rule(tg))
			return err
		},
		"RuleUpdate": func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			id, err := prepareRule(tx, w)
			if err != nil {
				return err
			}
			_, err = tx.RuleUpdate(w, store.RuleRow{ID: id, Key: "root.test", MatchKind: "domain", Action: "redirect", Target: tg, Enabled: true})
			return err
		},
		"FolderInsert": func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			_, _, err := tx.FolderInsert(w, store.FolderRow{Name: "f", Kind: "standard", Action: "redirect", Target: tg})
			return err
		},
		"FolderUpdate": func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			id, _, err := tx.FolderInsert(w, store.FolderRow{Name: "f", Kind: "standard"})
			if err != nil {
				return err
			}
			_, err = tx.FolderUpdate(w, store.FolderRow{ID: id, Name: "f", Kind: "standard", Action: "redirect", Target: tg})
			return err
		},
		"ServiceUpsert": func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			return tx.ServiceUpsert(w, store.ServiceRow{Slug: "youtube", Enabled: true, Action: "redirect", Target: tg})
		},
		"OptionsSet": func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			o, _, err := tx.Options(w.ID())
			if err != nil {
				return err
			}
			o.DefaultAction, o.DefaultTarget = "redirect", tg
			return tx.OptionsSet(w, o)
		},
	}

	write := func(t *testing.T, fn func(store.Tx, store.ProfileWrite, store.Target) error, tg store.Target) {
		t.Helper()
		f.exec(t, `DELETE FROM ctrlz.block_roots`)
		p := f.newProfile(t, f.B.Tenant, "root "+uuid.NewString())
		f.must(t, f.B.Tenant, func(tx store.Tx) error {
			w, g, err := tx.ProfileGuard(p)
			if err != nil || !g.Yes() {
				return errors.Join(err, errors.New("no guard"))
			}
			return fn(tx, w, tg)
		})
	}
	roots := func(t *testing.T, tenant uuid.UUID) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.block_roots WHERE tenant_id = $1`, tenant)
	}
	for name, fn := range writers {
		t.Run(name, func(t *testing.T) {
			// Fails when this writer does not call the ensure, or calls it for some kinds only.
			for _, tg := range through {
				write(t, fn, tg)
				if roots(t, f.B.Tenant) != 1 || roots(t, f.A.Tenant) != 0 {
					t.Errorf("%s: roots A %d, B %d, want the writer's account alone", tg.Kind, roots(t, f.A.Tenant), roots(t, f.B.Tenant))
				}
			}
			// Fails when every Redirect makes a root.
			for _, tg := range own {
				write(t, fn, tg)
				if roots(t, f.B.Tenant) != 0 {
					t.Errorf("%s: a destination of the user's own made a root", tg.Kind)
				}
			}
		})
	}

	// A second write in the same transaction, after the row was made, is not refused by the lock order.
	t.Run("two writes in one transaction", func(t *testing.T) {
		write(t, func(tx store.Tx, w store.ProfileWrite, tg store.Target) error {
			if err := writers["RulesInsert"](tx, w, tg); err != nil {
				return err
			}
			return writers["OptionsSet"](tx, w, tg)
		}, store.Target{Kind: "auto"})
		if roots(t, f.B.Tenant) != 1 {
			t.Errorf("roots of B = %d, want 1", roots(t, f.B.Tenant))
		}
	})
}
