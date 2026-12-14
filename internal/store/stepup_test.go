package store_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The step-up slot of a session (p1-auth 3.5a): one conditional UPDATE decides, so every wrong value spends nothing.

func h32(s string) []byte { x := sha256.Sum256([]byte(s)); return x[:] }

// TestAStepUpSpendsOnceForItsSessionAndTarget runs the tenant statements with two tenants, and the admin ones with the admin table.
func TestAStepUpSpendsOnceForItsSessionAndTarget(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	now := time.Now().UTC()
	until := now.Add(5 * time.Minute)
	const target = "POST /api-tokens"

	cookies := map[uuid.UUID][]byte{}
	mk := func(tx store.Tx, user uuid.UUID, name string) uuid.UUID {
		id, err := tx.SessionCreate(store.NewSession{At: now, UserID: user, TokenHash: h32("cookie-" + name), IdleExpiresAt: now.Add(2 * time.Hour),
			AbsoluteExpiresAt: now.Add(24 * time.Hour), AuthMethod: "password"})
		if err != nil {
			t.Fatal(err)
		}
		cookies[id] = h32("cookie-" + name)
		return id
	}
	var a1, a2, a3, b1 uuid.UUID
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) { a1, a2, a3 = mk(tx, f.A.User, "a1"), mk(tx, f.A.User, "a2"), mk(tx, f.A.User, "a3") })
	f.inTenant(t, s, f.B.Tenant, func(tx store.Tx) { b1 = mk(tx, f.B.User, "b1") })

	put := func(tenant, id uuid.UUID, hash []byte, tg string) bool {
		var ok bool
		f.inTenant(t, s, tenant, func(tx store.Tx) {
			var err error
			if ok, err = tx.SessionStepUpPut(id, cookies[id], hash, tg, until); err != nil {
				t.Fatal(err)
			}
		})
		return ok
	}
	spend := func(tenant, id uuid.UUID, hash []byte, tg string, at time.Time) bool {
		var ok bool
		f.inTenant(t, s, tenant, func(tx store.Tx) {
			var err error
			if ok, err = tx.SessionStepUpSpend(id, hash, tg, at); err != nil {
				t.Fatal(err)
			}
		})
		return ok
	}

	if !put(f.A.Tenant, a1, h32("one"), target) || !put(f.A.Tenant, a3, h32("three"), target) || !put(f.B.Tenant, b1, h32("one"), target) {
		t.Fatal("a live session refused a token")
	}
	// Another tenant cannot put into A's session.
	if put(f.B.Tenant, a1, h32("evil"), target) {
		t.Fatal("tenant B wrote into tenant A's session")
	}
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		if ok, err := tx.SessionRevoke(f.A.User, a3); err != nil || !ok {
			t.Fatal(ok, err)
		}
	})

	for name, c := range map[string]struct {
		tenant, id uuid.UUID
		hash       []byte
		target     string
		at         time.Time
	}{
		"the wrong hash":                   {f.A.Tenant, a1, h32("two"), target, now},
		"the wrong target":                 {f.A.Tenant, a1, h32("one"), "DELETE /api-tokens", now},
		"another session of the same user": {f.A.Tenant, a2, h32("one"), target, now},
		"tenant B with A's hash and id":    {f.B.Tenant, a1, h32("one"), target, now},
		"a revoked session":                {f.A.Tenant, a3, h32("three"), target, now},
		"the moment it ends":               {f.A.Tenant, a1, h32("one"), target, until},
		"after it ended":                   {f.A.Tenant, a1, h32("one"), target, until.Add(time.Second)},
	} {
		if spend(c.tenant, c.id, c.hash, c.target, c.at) {
			t.Errorf("%s spent a token", name)
		}
	}
	// None of the refusals touched the slot: the right values spend it once, and B's is its own.
	if !spend(f.A.Tenant, a1, h32("one"), target, now) {
		t.Fatal("the right values did not spend")
	}
	if spend(f.A.Tenant, a1, h32("one"), target, now) {
		t.Fatal("a token spent twice")
	}
	if !spend(f.B.Tenant, b1, h32("one"), target, now) {
		t.Fatal("tenant B's own token was lost")
	}

	// A second put replaces the first.
	put(f.A.Tenant, a2, h32("first"), target)
	put(f.A.Tenant, a2, h32("second"), target)
	if spend(f.A.Tenant, a2, h32("first"), target, now) || !spend(f.A.Tenant, a2, h32("second"), target, now) {
		t.Fatal("a second token did not replace the first")
	}
}

func TestAnAdminStepUpSpendsOnceForItsSessionAndTarget(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleAdmin)
	now := time.Now().UTC()
	until := now.Add(5 * time.Minute)
	const target = "POST /certificates"
	var admin uuid.UUID
	if err := f.superConn(t).QueryRow(f.ctx, `SELECT id FROM ctrlz.admin_users LIMIT 1`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	var s1, s2 uuid.UUID
	err := s.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		mk := func(n string) uuid.UUID {
			id, e := g.AdminSessionCreate(store.NewAdminSession{AdminID: admin, TokenHash: h32(n), IdleExpiresAt: now.Add(15 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour), At: now})
			if e != nil {
				err = e
			}
			return id
		}
		s1, s2 = mk("s1"), mk("s2")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	global := func(fn func(g store.GlobalTx) bool) bool {
		var ok bool
		if err := s.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error { ok = fn(g); return nil }); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !global(func(g store.GlobalTx) bool {
		ok, _ := g.AdminSessionStepUpPut(s1, h32("s1"), h32("one"), target, until)
		return ok
	}) {
		t.Fatal("a live admin session refused a token")
	}
	spend := func(id uuid.UUID, hash []byte, tg string, at time.Time) bool {
		return global(func(g store.GlobalTx) bool { ok, _ := g.AdminSessionStepUpSpend(id, hash, tg, at); return ok })
	}
	for name, ok := range map[string]bool{
		"the wrong hash":      spend(s1, h32("two"), target, now),
		"the wrong target":    spend(s1, h32("one"), "POST /nodes/x:approve", now),
		"another session":     spend(s2, h32("one"), target, now),
		"after it ended":      spend(s1, h32("one"), target, until),
		"the unknown session": spend(uuid.New(), h32("one"), target, now),
	} {
		if ok {
			t.Errorf("%s spent a token", name)
		}
	}
	if !spend(s1, h32("one"), target, now) || spend(s1, h32("one"), target, now) {
		t.Fatal("the right values must spend once and only once")
	}
}

// TestARotationAndARefreshDropTheStepUp: a token lives only with the cookie it was made under, and the three columns are all set or
// all NULL.
func TestARotationAndARefreshDropTheStepUp(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	now := time.Now().UTC()
	until := now.Add(5 * time.Minute)
	super := f.superConn(t)
	empty := func(table string, id uuid.UUID) bool {
		var n int
		if err := super.QueryRow(f.ctx, `SELECT count(*) FROM ctrlz.`+table+` WHERE id = $1 AND step_up_hash IS NULL AND step_up_target IS NULL AND step_up_until IS NULL`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	var rot, ref uuid.UUID
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		mk := func(n string) uuid.UUID {
			id, err := tx.SessionCreate(store.NewSession{At: now, UserID: f.A.User, TokenHash: h32(n), IdleExpiresAt: now.Add(2 * time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour), AuthMethod: "password"})
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		rot, ref = mk("rot"), mk("ref")
		for _, id := range []uuid.UUID{rot, ref} {
			if ok, err := tx.SessionStepUpPut(id, h32(map[uuid.UUID]string{rot: "rot", ref: "ref"}[id]), h32("tok"), "POST /api-tokens", until); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
		if ok, err := tx.SessionRotate(rot, h32("rot2"), now.Add(2*time.Hour), store.ReauthKeep, now, false); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if ok, err := tx.SessionRefreshToken(ref, h32("ref2"), now.Add(2*time.Hour), now); err != nil || !ok {
			t.Fatal(ok, err)
		}
	})
	if !empty("sessions", rot) || !empty("sessions", ref) {
		t.Fatal("a rotation or a refresh left the step-up slot of the old cookie")
	}

	// A partial row is refused by the table.
	for _, q := range []string{
		`UPDATE ctrlz.sessions SET step_up_hash = $2 WHERE id = $1`,
		`UPDATE ctrlz.sessions SET step_up_target = 'POST /x' WHERE id = $1`,
		`UPDATE ctrlz.sessions SET step_up_until = now() WHERE id = $1`,
	} {
		args := []any{rot}
		if q == `UPDATE ctrlz.sessions SET step_up_hash = $2 WHERE id = $1` {
			args = append(args, h32("x"))
		}
		if _, err := super.Exec(f.ctx, q, args...); err == nil {
			t.Errorf("a partial slot was accepted: %s", q)
		}
	}

	// The admin rotation.
	a := f.db.Store(f.ctx, t, store.RoleAdmin)
	var admin, as uuid.UUID
	if err := super.QueryRow(f.ctx, `SELECT id FROM ctrlz.admin_users LIMIT 1`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	err := a.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		if as, err = g.AdminSessionCreate(store.NewAdminSession{AdminID: admin, TokenHash: h32("as"), IdleExpiresAt: now.Add(15 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour), At: now}); err != nil {
			return err
		}
		if ok, err := g.AdminSessionStepUpPut(as, h32("as"), h32("tok"), "POST /certificates", until); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if ok, err := g.AdminSessionRotate(as, h32("as2"), now.Add(15*time.Minute)); err != nil || !ok {
			t.Fatal(ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !empty("admin_sessions", as) {
		t.Fatal("an admin rotation left the step-up slot of the old cookie")
	}
}

// TestAStepUpIsWrittenOnlyForTheCookieItWasMadeUnder: a proof that finishes after a rotation (or a refresh) has moved the session to
// another cookie writes nothing, for a tenant and for an admin (AU2-r1-5), and the peek reads the slot without spending it (AU2-r1-2).
func TestAStepUpIsWrittenOnlyForTheCookieItWasMadeUnder(t *testing.T) {
	f := newFixture(t)
	s := f.db.Store(f.ctx, t, store.RoleTenant)
	now := time.Now().UTC()
	until := now.Add(5 * time.Minute)
	const target = "POST /api-tokens"
	var sid uuid.UUID
	f.inTenant(t, s, f.A.Tenant, func(tx store.Tx) {
		var err error
		if sid, err = tx.SessionCreate(store.NewSession{At: now, UserID: f.A.User, TokenHash: h32("c1"), IdleExpiresAt: now.Add(2 * time.Hour),
			AbsoluteExpiresAt: now.Add(24 * time.Hour), AuthMethod: "password"}); err != nil {
			t.Fatal(err)
		}
		if ok, err := tx.SessionRotate(sid, h32("c2"), now.Add(2*time.Hour), store.ReauthKeep, now, false); err != nil || !ok {
			t.Fatal(ok, err)
		}
		// The proof was resolved under c1, and the rotation to c2 committed first.
		if ok, err := tx.SessionStepUpPut(sid, h32("c1"), h32("tok"), target, until); err != nil || ok {
			t.Fatalf("a put under the old cookie: %v %v", ok, err)
		}
		if ok, err := tx.SessionStepUpPut(sid, nil, h32("tok"), target, until); err != nil || ok {
			t.Fatalf("a put with no cookie: %v %v", ok, err)
		}
		if live, err := tx.SessionStepUpPeek(sid, h32("tok"), target, now); err != nil || live {
			t.Fatalf("the old cookie's put left a token: %v %v", live, err)
		}
		if ok, err := tx.SessionStepUpPut(sid, h32("c2"), h32("tok"), target, until); err != nil || !ok {
			t.Fatalf("a put under the current cookie: %v %v", ok, err)
		}
		// The peek says what the spend would say, and changes nothing.
		for name, c := range map[string]struct {
			hash   []byte
			target string
			at     time.Time
		}{
			"the wrong hash":   {h32("other"), target, now},
			"the wrong target": {h32("tok"), "DELETE /x", now},
			"after it ended":   {h32("tok"), target, until},
		} {
			if live, err := tx.SessionStepUpPeek(sid, c.hash, c.target, c.at); err != nil || live {
				t.Errorf("%s peeked as live: %v %v", name, live, err)
			}
		}
		for i := 0; i < 2; i++ {
			if live, err := tx.SessionStepUpPeek(sid, h32("tok"), target, now); err != nil || !live {
				t.Fatalf("peek %d of the live token: %v %v", i, live, err)
			}
		}
		if ok, err := tx.SessionStepUpSpend(sid, h32("tok"), target, now); err != nil || !ok {
			t.Fatalf("the peeks used the token up: %v %v", ok, err)
		}
	})

	a := f.db.Store(f.ctx, t, store.RoleAdmin)
	var admin, as uuid.UUID
	if err := f.superConn(t).QueryRow(f.ctx, `SELECT id FROM ctrlz.admin_users LIMIT 1`).Scan(&admin); err != nil {
		t.Fatal(err)
	}
	err := a.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
		if as, err = g.AdminSessionCreate(store.NewAdminSession{AdminID: admin, TokenHash: h32("ac1"), IdleExpiresAt: now.Add(15 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour), At: now}); err != nil {
			return err
		}
		if ok, err := g.AdminSessionRotate(as, h32("ac2"), now.Add(15*time.Minute)); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if ok, err := g.AdminSessionStepUpPut(as, h32("ac1"), h32("tok"), "POST /certificates", until); err != nil || ok {
			t.Fatalf("an admin put under the old cookie: %v %v", ok, err)
		}
		if ok, err := g.AdminSessionStepUpPut(as, h32("ac2"), h32("tok"), "POST /certificates", until); err != nil || !ok {
			t.Fatalf("an admin put under the current cookie: %v %v", ok, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
