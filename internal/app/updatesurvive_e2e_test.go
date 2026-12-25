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
	"strconv"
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
	// g is the getter the worker fetches from, so a test can serve another month.
	g *geoGetter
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
	return newGeoActiveAt(t, ctx, d, st, nil)
}

// newGeoActiveAt is newGeoActive with the engine's own clock (nil reads the machine's).
func newGeoActiveAt(t *testing.T, ctx context.Context, d *testpg.DB, st *store.Store, now appclock.Func) *geoActive {
	t.Helper()
	h := newGeoHost(t)
	reg := geoRegistry(t)
	g := &geoGetter{bodies: map[string][]byte{geoLicenceURL: geoLicence}}
	g.serve(geoSet(t, appclock.Now().Add(-72*time.Hour), false))
	a := &geoActive{ctx: ctx, d: d, st: st, h: h, e: geoWorkerAt(t, h, st, reg, g, true, now), admin: uuid.New(), g: g}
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

// T-361 (an offline file refused after its class is known), p6-ops 6.2 item 5 and 6.6, over the real SQL. TestARefusedOfflineFileKeepsTheActiveVersionAndAlertsOnce
// of internal/updates says it over a fake database; here the same promise runs through bundle_uploads, update_status, bundles and alerts.
//
// While a geoip version is active, three files in turn, each validly signed with catalog_offline and otherwise a good bundle, lie in the inbox with an
// upload row `received`: one of a version below the active one (a replay), one whose manifest expired ten days ago, and a second replay. The archive
// reader refuses each after it has read the kind, so unlike a wrong signature each names its class. After each beat:
//   - the upload row is `failed` with not_fresh, and the inbox is empty;
//   - the class row counts n failures with last_error not_fresh and state failing, and keeps its active version, last_ok_at and next_try_at (an
//     imported file is not the scheduler's try, so it moves no timer); every other class row is whole;
//   - the bundle rows, the three active rows, the files of both trees, the active version and the number of alerts equal the snapshot, but for the
//     one update_failed alert of the third beat: none after one failure and after two, exactly one open alert naming not_fresh after three.
//
// Mutations that fail it: a refusal that names no class (no failure counted); a failure counted twice or not at all; an upload row left `received` or
// answered with another code; a refused file that leaves a bundles row or touches the active rows or trees; an alert raised before the third failure or
// twice; a refusal that moves next_try_at (the next scheduled fetch would then be due at once, or never); the code left out of the alert.
func TestARefusedOfflineGeoIPFileOverRealSQLCountsAgainstItsClassAndAlertsOnAThirdFailure(t *testing.T) {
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
	var wasGeo store.UpdateClass
	for _, cl := range was.classes {
		if cl.Class == "geoip" {
			wasGeo = cl
		}
	}
	if wasGeo.ActiveVersion == nil || wasGeo.LastOKAt == nil || wasGeo.NextTryAt == nil || wasGeo.Failures != 0 {
		t.Fatalf("the class row before the files is %+v, want an active version, a last success and a next try", wasGeo)
	}

	offline := func(env *signv1.Envelope) {
		pub := a.h.offline.Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(a.h.offline, manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	cases := []struct {
		name       string
		ahead, age time.Duration
	}{
		// The active version is the minute of the first beat, so two days back is below it, and the manifest is young.
		{"a version below the active one", -48 * time.Hour, 0},
		// The version is above the active one (an hour ahead is inside the day CheckManifestFresh allows); only the 90 days of the manifest are over.
		{"an expired manifest", time.Hour, 100 * 24 * time.Hour},
		{"another version below the active one", -72 * time.Hour, 0},
	}
	for i, cs := range cases {
		n := i + 1
		step := cs.name
		city, asn, country := geoSet(t, appclock.Now().Add(-time.Duration(30-n)*time.Hour), false)
		file, _ := geoBundleAged(t, a.h, reg, city, asn, country, cs.ahead, cs.age, offline)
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
		if state != "failed" || code != string(updates.CodeNotFresh) {
			t.Fatalf("%s: upload row %q with %q, want failed with not_fresh", step, state, code)
		}
		if left, err := os.ReadDir(a.h.inbox); err != nil || len(left) != 0 {
			t.Fatalf("%s: the inbox holds %d entries after the beat (%v), want none", step, len(left), err)
		}

		row := classRow(t, ctx, st, "geoip")
		if row.Failures != n || row.LastError != string(updates.CodeNotFresh) || row.State != "failing" || row.LastTryAt == nil {
			t.Fatalf("%s: class row %+v, want %d failures with not_fresh", step, row, n)
		}
		if !reflect.DeepEqual(row.ActiveVersion, wasGeo.ActiveVersion) || !reflect.DeepEqual(row.LastOKAt, wasGeo.LastOKAt) || !reflect.DeepEqual(row.NextTryAt, wasGeo.NextTryAt) {
			t.Fatalf("%s: the class row moved more than its failure: %+v, was %+v", step, row, wasGeo)
		}

		now := a.snapshot(t)
		for _, cl := range now.classes {
			if cl.Class == "geoip" {
				continue
			}
			for _, w := range was.classes {
				if w.Class == cl.Class && !reflect.DeepEqual(cl, w) {
					t.Fatalf("%s: the row of class %s moved: %+v, was %+v", step, cl.Class, cl, w)
				}
			}
		}
		if len(now.classes) != len(was.classes) {
			t.Fatalf("%s: %d class rows, were %d", step, len(now.classes), len(was.classes))
		}
		wantAlerts := was.alerts
		if n == 3 {
			wantAlerts++
		}
		if now.alerts != wantAlerts {
			t.Fatalf("%s: %d alerts, want %d", step, now.alerts, wantAlerts)
		}
		// What is left to compare is the rest of the snapshot, whole.
		now.classes, now.alerts = was.classes, was.alerts
		now.same(t, step, was)

		open, resolved, alertCode := updateFailedAlerts(t, ctx, d, "geoip")
		switch {
		case n < 3 && (open != 0 || resolved != 0):
			t.Fatalf("%s: %d open and %d resolved update_failed alerts, want none before the third failure", step, open, resolved)
		case n == 3 && (open != 1 || resolved != 0 || alertCode != string(updates.CodeNotFresh)):
			t.Fatalf("%s: %d open, %d resolved, code %q, want exactly one open alert naming not_fresh", step, open, resolved, alertCode)
		}
	}
	// T-361, p6-ops 6.6: the alert is a warning and names the version still in force, which is the class row's active version, with the class and the
	// code. The loop above reads it by kind, key and code alone, so a raise that passed another version or severity would have stayed green.
	var severity, alertClass, alertVersion, alertCode string
	if err := d.Scan(ctx, `SELECT severity, coalesce(params ->> 'class', ''), coalesce(params ->> 'version', ''), coalesce(params ->> 'code', '')
		FROM ctrlz.alerts WHERE kind = 'update_failed' AND params ->> 'key' = 'geoip' AND resolved_at IS NULL`, nil, &severity, &alertClass, &alertVersion, &alertCode); err != nil {
		t.Fatalf("read the open alert: %v", err)
	}
	if want := strconv.FormatInt(*wasGeo.ActiveVersion, 10); severity != "warning" || alertClass != "geoip" || alertVersion != want || alertCode != string(updates.CodeNotFresh) {
		t.Fatalf("the alert is %q for class %q at version %q with code %q, want a warning for geoip at the version in force %s with not_fresh", severity, alertClass, alertVersion, alertCode, want)
	}
}
