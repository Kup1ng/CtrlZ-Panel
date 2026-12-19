package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-361 over the real SQL: the manual fetch of a failing class and a wrongly signed file. The tests of internal/updates (survive_manual_test.go,
// survive_inbox_test.go) say what the engine promises over an in-memory database; these run the same promises through the store and its constraints
// (bundle_requests, bundle_uploads, update_status, alerts, bundles), and a geoip class whose active version was made by the real importer.

// geoActive is a worker whose geoip class has an active month, made by the real wiring: the state a failing request or a forged file must leave alone.
type geoActive struct {
	ctx   context.Context
	d     *testpg.DB
	st    *store.Store
	h     geoHost
	e     *updates.Engine
	admin uuid.UUID
}

// snapshot is everything a refused try must not move: the class rows (every class, whole), the bundle rows of the geoip kind, the three active
// rows, the files of both trees (bundles and the geoip directory, by content), the number of alerts, and the version the engine holds as active.
type snapshot struct {
	classes []store.UpdateClass
	bundles []store.Bundle
	rows    map[string]string
	tree    map[string]string
	alerts  int64
	version uint64
	dir     string
}

func (a *geoActive) snapshot(t *testing.T) snapshot {
	t.Helper()
	var s snapshot
	if err := a.st.WithGlobal(a.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) { s.classes, err = g.UpdateStatusAll(); return }); err != nil {
		t.Fatal(err)
	}
	s.bundles = geoBundleRows(t, a.ctx, a.st)
	s.rows = activeGeoRows(t, a.ctx, a.st)
	s.tree = map[string]string{}
	for _, root := range []string{a.h.bundles, a.h.geoip} {
		err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
			if err != nil || de.IsDir() {
				return err
			}
			rel, err := filepath.Rel(filepath.Dir(root), p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			s.tree[filepath.ToSlash(rel)] = geoHex(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := a.d.Scan(a.ctx, `SELECT count(*) FROM ctrlz.alerts`, nil, &s.alerts); err != nil {
		t.Fatal(err)
	}
	v, dir, ok, err := a.e.ActiveBundle(a.ctx, signv1.Kind_KIND_GEOIP)
	if err != nil || !ok {
		t.Fatalf("no active geoip version: ok %v error %v", ok, err)
	}
	s.version, s.dir = v, dir
	return s
}

// same fails the test at the first part of the snapshot that moved, and says which.
func (s snapshot) same(t *testing.T, step string, was snapshot) {
	t.Helper()
	switch {
	case !reflect.DeepEqual(s.classes, was.classes):
		t.Fatalf("%s: the class rows moved: %+v, were %+v", step, s.classes, was.classes)
	case !reflect.DeepEqual(s.bundles, was.bundles):
		t.Fatalf("%s: the bundle rows moved: %+v, were %+v", step, s.bundles, was.bundles)
	case !reflect.DeepEqual(s.rows, was.rows):
		t.Fatalf("%s: the active geoip rows moved: %v, were %v", step, s.rows, was.rows)
	case !reflect.DeepEqual(s.tree, was.tree):
		t.Fatalf("%s: the files of the bundles tree or the geoip directory changed: %v, were %v", step, s.tree, was.tree)
	case s.alerts != was.alerts:
		t.Fatalf("%s: %d alerts, were %d", step, s.alerts, was.alerts)
	case s.version != was.version || s.dir != was.dir:
		t.Fatalf("%s: the active version is %d in %q, was %d in %q", step, s.version, s.dir, was.version, was.dir)
	}
}

// newGeoActive makes the worker and takes its first month in, through the real fetch function and importer (as TestGeoIPFailures... does).
func newGeoActive(t *testing.T, ctx context.Context, d *testpg.DB, st *store.Store) *geoActive {
	t.Helper()
	h := newGeoHost(t)
	reg := geoRegistry(t)
	g := &geoGetter{bodies: map[string][]byte{geoLicenceURL: geoLicence}}
	g.serve(geoSet(t, appclock.Now().Add(-72*time.Hour), false))
	a := &geoActive{ctx: ctx, d: d, st: st, h: h, e: geoWorker(t, h, st, reg, g), admin: uuid.New()}
	if err := a.e.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	if v, _, ok, err := a.e.ActiveBundle(ctx, signv1.Kind_KIND_GEOIP); err != nil || !ok || v == 0 {
		t.Fatalf("the first month is not active: version %d ok %v error %v", v, ok, err)
	}
	if err := d.Exec(ctx, `INSERT INTO ctrlz.admin_users (id, username, password_hash) VALUES ($1, 'survive-admin', 'x')`, a.admin.String()); err != nil {
		t.Fatalf("the admin: %v", err)
	}
	return a
}

// T-361 (manual path), p6-ops 6.2 item 5 and 6.6, over the real SQL: an operator's fetch of a class that cannot be reached. Three requests in a
// row, each answered `unreachable` with its done time set; each is a failed try, so the class row counts 1, 2 and 3 failures with the code, and the
// third raises the one update_failed alert of the class (none before). Through all three the active version and its rows are as they were. A good
// fetch asked for after that answers `ok`, ends the streak (no failures) and resolves the alert, which stays as one resolved row.
//
// The class is geoip because its active version is a published bundle with rows and files, which a failed try must leave alone. The first month is
// taken in by the real wiring; the requests are run by a second engine over the same database whose fetch function is scripted, because the real
// one would find no source to fetch from a getter that answers nothing (a refused source is a try of its own kind, not the failure under test).
//
// Mutations that fail it: a request left open (no done time) after a failed try; a result code other than the failure's own; a failed manual try that
// is not counted, or is counted twice (the request and the class pass of the same beat); the alert raised before the third failure, or on every
// failure; a good fetch that leaves the alert open or the failures standing; a failure that deactivates, moves or deletes anything of the active
// version.
func TestManualFetchRequestsOfAFailingClassCountFailuresAndRaiseOneAlert(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	a := newGeoActive(t, ctx, d, st)

	script := &fetchScript{mode: "unreachable"}
	runner := updateWorker(t, a.h, st, map[updates.Class]updates.FetchFunc{updates.ClassGeoIP: script.Fetch},
		&stubImporter{kind: signv1.Kind_KIND_GEOIP, res: updates.Unchanged()})
	// A beat with no request first: the second engine's own start (its tree check, its class rows) is over, so what moves below is the requests'.
	if err := runner.Tick(ctx); err != nil {
		t.Fatalf("first beat of the second engine: %v", err)
	}
	was := a.snapshot(t)
	activeVersion := classRow(t, ctx, st, "geoip").ActiveVersion
	if activeVersion == nil {
		t.Fatal("the class row names no active version")
	}

	request := func() uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := d.Scan(ctx, `INSERT INTO ctrlz.bundle_requests (action, class, created_by) VALUES ('fetch', 'geoip', $1) RETURNING id`, []any{a.admin.String()}, &id); err != nil {
			t.Fatalf("the fetch request: %v", err)
		}
		return id
	}
	answer := func(id uuid.UUID) (done bool, code string) {
		t.Helper()
		if err := d.Scan(ctx, `SELECT done_at IS NOT NULL, coalesce(result_code, '') FROM ctrlz.bundle_requests WHERE id = $1`, []any{id}, &done, &code); err != nil {
			t.Fatalf("read the request: %v", err)
		}
		return done, code
	}

	for round := 1; round <= 3; round++ {
		id := request()
		if err := runner.Tick(ctx); err != nil {
			t.Fatalf("beat of request %d: %v", round, err)
		}
		if done, code := answer(id); !done || code != "unreachable" {
			t.Fatalf("request %d: done %v with result %q, want done with unreachable", round, done, code)
		}
		row := classRow(t, ctx, st, "geoip")
		if row.Failures != round || row.LastError != "unreachable" || row.State != "failing" {
			t.Fatalf("request %d: class row %+v, want %d failures with unreachable", round, row, round)
		}
		if row.ActiveVersion == nil || *row.ActiveVersion != *activeVersion {
			t.Fatalf("request %d: the class row's active version is %v, was %d", round, row.ActiveVersion, *activeVersion)
		}
		// Only the class row's own failure fields differ from the snapshot: the rest of it is what a failed try must not touch.
		now := a.snapshot(t)
		now.classes, now.alerts = was.classes, was.alerts
		now.same(t, "request "+string(rune('0'+round)), was)

		open, resolved, code := updateFailedAlerts(t, ctx, d, "geoip")
		switch {
		case round < 3 && (open != 0 || resolved != 0):
			t.Fatalf("request %d: %d open and %d resolved alerts, want none before the third failure", round, open, resolved)
		case round == 3 && (open != 1 || resolved != 0 || code != "unreachable"):
			t.Fatalf("request 3: %d open, %d resolved, code %q, want exactly one open alert naming unreachable", open, resolved, code)
		}
	}

	// A good fetch: the streak ends, the alert is resolved and not deleted.
	script.set("ok")
	id := request()
	if err := runner.Tick(ctx); err != nil {
		t.Fatalf("beat of the good request: %v", err)
	}
	if done, code := answer(id); !done || code != "ok" {
		t.Fatalf("the good request: done %v with result %q, want done with ok", done, code)
	}
	if row := classRow(t, ctx, st, "geoip"); row.Failures != 0 || row.LastError != "" || row.State != "ok" {
		t.Fatalf("after a good fetch the class row is %+v, want ok with no failure", row)
	}
	if open, resolved, _ := updateFailedAlerts(t, ctx, d, "geoip"); open != 0 || resolved != 1 {
		t.Fatalf("after a good fetch: %d open, %d resolved, want none open and the one resolved", open, resolved)
	}
	var resolvedAt bool
	if err := d.Scan(ctx, `SELECT bool_and(resolved_at IS NOT NULL) FROM ctrlz.alerts WHERE kind = 'update_failed' AND params ->> 'key' = 'geoip'`, nil, &resolvedAt); err != nil || !resolvedAt {
		t.Fatalf("the alert has no resolved_at after a good fetch: %v %v", resolvedAt, err)
	}
}

// T-361 (wrongly signed file), p6-ops 6.2 as built item 2 and 11.4, over the real SQL: while a geoip version is active, a file whose envelope has
// no valid signature of the catalogue grant is put in the inbox with its upload row `received`. Two kinds of forgery, twice each: the signature of a
// key that is in no root, and the offline catalogue key's own id over bytes that do not verify. Each file is otherwise a good bundle of a newer month
// (geoBundleSigned), so only its signature is wrong.
//
// A signature refusal names no class: the upload row is `failed` with `signature`, and the whole of what the engine keeps is as it was: every class
// row (compared whole, not by the geoip row alone), the bundle rows, the three active rows, the files of the bundles tree and the geoip directory,
// the active version, and the alerts (not one update_failed, not one of any kind). The inbox is empty after each beat.
//
// Mutations that fail it: a signature refusal that records against a class (a failure on a class row, or an update_failed alert); an upload row left
// `received` or answered with another code; a refused file left in the inbox; a refusal that stages, activates or deletes any bundle or file; the
// archive reader's verifier counting a granted key id without checking the signature (the second kind). The second kind is refused by the reader's
// threshold check before signerOf runs, so it does not pin signerOf alone; that needs a file with one valid panel-key signature next to a granted-id
// forgery, which belongs to the p6-ops 6.2 item 3 tests.
func TestAWronglySignedGeoIPFileOverRealSQLKeepsEverythingAndRaisesNoClassAlert(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	st := d.Store(ctx, t, store.RoleWorker)
	a := newGeoActive(t, ctx, d, st)
	reg := geoRegistry(t)
	// One beat with no file, so the snapshot is of a steady state and not of a first pass.
	if err := a.e.Tick(ctx); err != nil {
		t.Fatalf("idle beat: %v", err)
	}
	was := a.snapshot(t)

	stray := func(env *signv1.Envelope) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(priv, manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	grantedIDBadBytes := func(env *signv1.Envelope) {
		sig := make([]byte, ed25519.SignatureSize)
		if _, err := rand.Read(sig); err != nil {
			t.Fatal(err)
		}
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(a.h.offline.Public().(ed25519.PublicKey)), Sig: sig})
	}
	cases := []struct {
		name string
		sign func(*signv1.Envelope)
	}{{"a signer that is not in the root", stray}, {"a granted key id with bytes that do not verify", grantedIDBadBytes}}

	n := 0
	for _, cs := range cases {
		for round := 1; round <= 2; round++ {
			n++
			step := cs.name + ", file " + string(rune('0'+round))
			city, asn, country := geoSet(t, appclock.Now().Add(-time.Duration(20-n)*time.Hour), false)
			file, _ := geoBundleSigned(t, a.h, reg, city, asn, country, time.Duration(n)*time.Hour, cs.sign)
			sum := sha256.Sum256(file)
			var up uuid.UUID
			if err := d.Scan(ctx, `INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, sha256, state) VALUES ($1, $2, $3, 'received') RETURNING id`,
				[]any{a.admin.String(), int64(len(file)), sum[:]}, &up); err != nil {
				t.Fatalf("%s: the upload row: %v", step, err)
			}
			if err := os.WriteFile(filepath.Join(a.h.inbox, hex.EncodeToString(sum[:])+".ctrlz"), file, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := a.e.Tick(ctx); err != nil {
				t.Fatalf("%s: tick: %v", step, err)
			}

			var state, code string
			if err := d.Scan(ctx, `SELECT state, coalesce(error_code, '') FROM ctrlz.bundle_uploads WHERE id = $1`, []any{up}, &state, &code); err != nil {
				t.Fatal(err)
			}
			if state != "failed" || code != string(updates.CodeSignature) {
				t.Fatalf("%s: upload row %q with %q, want failed with signature", step, state, code)
			}
			if left, err := os.ReadDir(a.h.inbox); err != nil || len(left) != 0 {
				t.Fatalf("%s: the inbox holds %d entries after the beat (%v), want none", step, len(left), err)
			}
			var stale int64
			if err := d.Scan(ctx, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'update_failed'`, nil, &stale); err != nil || stale != 0 {
				t.Fatalf("%s: %d update_failed alerts (%v), want none for a file that names no class", step, stale, err)
			}
			a.snapshot(t).same(t, step, was)
		}
	}
}
