package restore

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Tests of the review fixes of package C1R (C1R-2, C1R-6, C1R-10, C1R-SEC-5, C1R-SEC-7 and the drain of a new server).

// withEmptyByDesign gives the rig the Compose file of a real release in the part that matters here: two secret files that gen-secrets.sh makes empty.
func withEmptyByDesign(t *testing.T, r *secretsRig) {
	t.Helper()
	wf(t, filepath.Join(r.rel, "deploy/compose/docker-compose.yml"), "secrets:\n  pg_super:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/pg_super\n"+
		"  spool_key_prev:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/spool_key_prev\n  egress_proxy:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/egress_proxy\n", 0o644)
}

// TestEmptyByDesignSecretFilesArePresent (C1R-2): a live server whose spool_key_prev and egress_proxy are empty, as gen-secrets.sh makes them, is not
// missing them; any other empty file is. A new server gets both files from the object as empty files, and gets them empty even from an object that lacks
// them, so Compose finds its bind sources. Mutation: counting every empty file as missing fails the first row; skipping empty entries in the placing
// fails the second.
func TestEmptyByDesignSecretFilesArePresent(t *testing.T) {
	r := newSecretsRig(t)
	withEmptyByDesign(t, r)
	wf(t, filepath.Join(r.cfg.Dir, "pg_super"), "live", 0o644)
	wf(t, filepath.Join(r.cfg.Dir, "spool_key_prev"), "", 0o644)
	wf(t, filepath.Join(r.cfg.Dir, "egress_proxy"), "", 0o644)
	mode, missing, err := r.h.SecretsMode(context.Background(), State{})
	if err != nil || mode != SecretsLive || len(missing) != 0 {
		t.Fatalf("a healthy live server: %q %v %v", mode, missing, err)
	}
	wf(t, filepath.Join(r.cfg.Dir, "pg_super"), "", 0o644)
	if _, missing, _ = r.h.SecretsMode(context.Background(), State{}); len(missing) != 1 || missing[0] != "pg_super" {
		t.Fatalf("an empty password file is a fault: %v", missing)
	}

	for _, withEntries := range []bool{true, false} {
		r = newSecretsRig(t)
		withEmptyByDesign(t, r)
		set := &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/pg_super": []byte(markerValue)})}
		if withEntries {
			set.Entries["secrets/spool_key_prev"] = secret.NewBytes([]byte{})
			set.Entries["secrets/egress_proxy"] = secret.NewBytes([]byte{})
		}
		r.setOpen(set, 5)
		mode, _, _ = r.h.SecretsMode(context.Background(), State{})
		if mode != SecretsNew {
			t.Fatalf("mode %q", mode)
		}
		if _, err := r.h.PlaceSecrets(context.Background(), State{}, mode); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"spool_key_prev", "egress_proxy"} {
			fi, err := os.Stat(filepath.Join(r.cfg.Dir, n))
			if err != nil || fi.Size() != 0 {
				t.Fatalf("withEntries=%v: %s: %v", withEntries, n, err)
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o444 {
				t.Errorf("%s mode %v", n, fi.Mode().Perm())
			}
		}
		if strings.Contains(r.out.String(), "not on the list") {
			t.Errorf("an empty file by design was left out: %q", r.out.String())
		}
	}
}

// TestCopyCatalogCutInTheMiddleIsCompletedNotForked (C1R-6): a copy that was cut leaves its marker and some files; the next run brings the rest and removes
// the marker, and it never takes the half for the server's own chain. A marker for another catalog is refused. Mutation: dropping the marker check makes the
// second file never arrive.
func TestCopyCatalogCutInTheMiddleIsCompletedNotForked(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	lines, rows := gapLines(t, 2)
	wf(t, filepath.Join(from, "catalog-202611.jsonl"), rows[0], 0o640)
	wf(t, filepath.Join(from, "catalog-202612.jsonl"), rows[1], 0o640)
	// what a kill after the first file leaves
	wf(t, filepath.Join(to, copyMarker), "catalog-202611.jsonl\ncatalog-202612.jsonl\n", 0o640)
	wf(t, filepath.Join(to, "catalog-202611.jsonl"), rows[0], 0o640)
	wf(t, filepath.Join(to, ".tmp-deadbeef"), "half", 0o600)
	n, _, err := copyCatalog(from, to, lines, false)
	if err != nil || n != 1 {
		t.Fatalf("copied %d, %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "catalog-202612.jsonl")); string(b) != rows[1] {
		t.Fatalf("the second file: %q", b)
	}
	if _, err := os.Lstat(filepath.Join(to, copyMarker)); err == nil {
		t.Fatal("the marker stayed")
	}
	if names, _ := catalog.ListFiles(to); len(names) != 2 {
		t.Fatalf("files %v", names)
	}
	// finished, so the same call is now the server's own chain
	if n, _, err := copyCatalog(from, to, lines, false); err != nil || n != 0 {
		t.Fatalf("after the copy %d %v", n, err)
	}
	// a marker of another catalog
	other := t.TempDir()
	wf(t, filepath.Join(other, copyMarker), "catalog-209901.jsonl\n", 0o640)
	if _, _, err := copyCatalog(from, other, lines, false); err == nil {
		t.Fatal("a copy of another catalog was continued")
	}
}

// TestPlaceSecretsCopiesTheCatalogInEveryPlacingMode: a new-server run saves the flag word first, so a run cut in the copy resumes as `replace`; the copy
// must still be finished then (C1R-6). Mutation: copying only in new mode leaves the catalog half copied.
func TestPlaceSecretsCopiesTheCatalogInEveryPlacingMode(t *testing.T) {
	r := newSecretsRig(t)
	from, to := t.TempDir(), t.TempDir()
	lines, rows := gapLines(t, 1)
	wf(t, filepath.Join(from, "catalog-202612.jsonl"), rows[0], 0o640)
	wf(t, filepath.Join(r.cfg.Dir, "pg_super"), "live", 0o644)
	wf(t, filepath.Join(r.cfg.Dir, "policy_key"), "live", 0o644)
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/pg_super": []byte("x")})}, 4)
	cfg := Config{Ops: t.TempDir(), Host: r.h, Repo: from, ServerRepo: to}
	st := State{Step: 3, Flags: []string{"secrets"}}
	if err := Save(Path(cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	if err := cfg.placeSecrets(context.Background(), &st, lines); err != nil {
		t.Fatal(err)
	}
	if names, _ := catalog.ListFiles(to); len(names) != 1 {
		t.Fatalf("the catalog was not copied: %v", names)
	}
}

// TestComposeEnvKeepsTheHostProfile (C1R-10): the object of a `standard` host does not put its memory sizes on a `small` host; the same profile does.
// Mutation: applying every key fails the first row.
func TestComposeEnvKeepsTheHostProfile(t *testing.T) {
	for _, c := range []struct {
		name, host, wantMem string
		wantKept            bool
	}{{"another profile", "CTRLZ_PROFILE=small\nMEM_POSTGRES=1536m\n", "MEM_POSTGRES=1536m", true}, {"the same profile", "CTRLZ_PROFILE=standard\nMEM_POSTGRES=1536m\n", "MEM_POSTGRES=4g", false}} {
		t.Run(c.name, func(t *testing.T) {
			r := newSecretsRig(t)
			wf(t, filepath.Join(r.rel, "deploy/compose/profiles/standard.env"), "CTRLZ_PROFILE=standard\nMEM_POSTGRES=4g\n", 0o644)
			wf(t, filepath.Join(r.cfg.ComposeEnv), c.host, 0o644)
			set := &SecretsSet{Entries: entriesOf(map[string][]byte{"compose.env": []byte("CTRLZ_PROFILE=standard\nMEM_POSTGRES=4g\nCTRLZ_FOO=from-object\n")})}
			r.setOpen(set, 1)
			if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(r.cfg.ComposeEnv)
			if !strings.Contains(string(got), c.wantMem) || !strings.Contains(string(got), "CTRLZ_FOO=from-object") {
				t.Fatalf("compose.env: %q", got)
			}
			if kept := strings.Contains(r.out.String(), "profile-sized keys kept"); kept != c.wantKept {
				t.Fatalf("output %q", r.out.String())
			}
		})
	}
}

// TestCatalogKeysOfflineComesFromTheInstalledRoot (C1R-SEC-5): the object adds to Panel, but Offline is the installed root's catalog grant less Panel, never
// the object's list; an id that is no key id is refused. Mutation: taking the object's Offline fails the first check.
func TestCatalogKeysOfflineComesFromTheInstalledRoot(t *testing.T) {
	r := newSecretsRig(t)
	grant := []byte("0123456789abcdef")
	foreign := hex.EncodeToString([]byte("fedcba9876543210"))
	panelID := hex.EncodeToString([]byte("PPPPPPPPPPPPPPPP"))
	root := &signv1.Root{Version: 1, Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{grant}}}}
	enc, err := trust.EncodeRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.cfg.Trust, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg.Trust, trust.RootFile), enc, 0o644); err != nil {
		t.Fatal(err)
	}
	obj := `{"panel":["` + panelID + `"],"offline":["` + foreign + `"]}`
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"trust/catalog-keys.json": []byte(obj)})}, 1)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	got, err := trust.ReadCatalogKeys(r.cfg.Trust)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Panel) != 1 || got.Panel[0] != panelID || len(got.Offline) != 1 || got.Offline[0] != hex.EncodeToString(grant) {
		t.Fatalf("catalog-keys.json: %+v", got)
	}
	// an id that is not 32 hex characters leaves the file as it was and is printed
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"trust/catalog-keys.json": []byte(`{"panel":["../x"],"offline":[]}`)})}, 2)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	again, _ := trust.ReadCatalogKeys(r.cfg.Trust)
	if len(again.Panel) != 1 || !strings.Contains(r.out.String(), "trust/catalog-keys.json") {
		t.Fatalf("%+v %q", again, r.out.String())
	}
}

// TestCHSetFreshEnough (C1R-SEC-7): a set older than the finished purge rows of the base (30 days, a day of margin) is refused, a newer one passes. Mutation:
// dropping the check lets a stale set through.
func TestCHSetFreshEnough(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	line := func(d time.Duration) catalog.Line {
		return catalog.Line{Kind: catalog.KindClickHouse, Time: base.Add(d).Format(catalog.TimeLayout)}
	}
	if err := CHSetFreshEnough(base, line(-10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := CHSetFreshEnough(base, line(-31*24*time.Hour)); err == nil {
		t.Fatal("a set 31 days older than the base was accepted")
	}
	if err := CHSetFreshEnough(base, catalog.Line{Kind: catalog.KindClickHouse}); err == nil {
		t.Fatal("a set with no time was accepted")
	}
	// step 9 refuses before it truncates anything
	h, _ := newHost(t)
	h.Lines = []catalog.Line{{N: 1, Kind: catalog.KindBase, StartTime: base.Format(catalog.TimeLayout)}, {N: 2, Kind: catalog.KindClickHouse, Time: base.Add(-40 * 24 * time.Hour).Format(catalog.TimeLayout)}}
	h.ClickHouse = func(context.Context, catalog.Line) error { t.Error("the stale set was restored"); return nil }
	if err := h.RestoreOthers(context.Background(), State{BaseLine: 1, CHLine: 2, Flags: []string{"clickhouse"}}); err == nil {
		t.Fatal("step 9 restored a stale set")
	}
}

// TestDrainSkipsANewServer (C1R-4): a new server has no data directory and no queue, and its sign.key arrives in step 4, so the drain is not asked for.
func TestDrainSkipsANewServer(t *testing.T) {
	h, _ := newHost(t)
	h.Drain = func(context.Context) error { return errors.New("sign.key is not there yet") }
	if err := os.RemoveAll(h.PGData); err != nil {
		t.Fatal(err)
	}
	if err := h.DrainWAL(context.Background()); err != nil {
		t.Fatalf("a new server: %v", err)
	}
	if err := os.MkdirAll(h.PGData, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := h.DrainWAL(context.Background()); err == nil {
		t.Fatal("a server with a data directory skipped its drain")
	}
}

// TestCHSetFreshEnoughJudgesTheRestoredTime (R2-7): the finished purge rows live 30 days from their own end, in the database as it is at the restore target, which is
// days after the base started. A set 28 days older than the base passes against the base and fails against a target a week later. Mutation: judging against the
// base start accepts the set.
func TestCHSetFreshEnoughJudgesTheRestoredTime(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	set := catalog.Line{Kind: catalog.KindClickHouse, Time: base.Add(-28 * 24 * time.Hour).Format(catalog.TimeLayout)}
	if err := CHSetFreshEnough(base, set); err != nil {
		t.Fatalf("against the base start: %v", err)
	}
	if err := CHSetFreshEnough(base.Add(7*24*time.Hour), set); err == nil {
		t.Fatal("a set 35 days older than the restore target was accepted")
	}
	// Step 9 reads the time from restore.json.
	h, _ := newHost(t)
	h.Lines = []catalog.Line{{N: 1, Kind: catalog.KindBase, StartTime: base.Format(catalog.TimeLayout)}, func() catalog.Line { l := set; l.N = 2; return l }()}
	h.ClickHouse = func(context.Context, catalog.Line) error { t.Error("the stale set was restored"); return nil }
	st := State{BaseLine: 1, CHLine: 2, Flags: []string{"clickhouse"}, Until: base.Add(7 * 24 * time.Hour).Format(catalog.TimeLayout)}
	if err := h.RestoreOthers(context.Background(), st); err == nil {
		t.Fatal("step 9 restored a set that is too old for the target")
	}
}

// J3: under `--release N` the link names N and N's host-backup.sh may be older than the verb `migrate-analytics`, so step 9 runs the ClickHouse migrations
// through the host tool's own script; without --release it is the verb of the release in use. Mutation: calling the verb whatever the release says puts
// "migrate-analytics" in the verbs of the first case, where an older script answers "unknown verb" and the restore stops after the data was replaced.
func TestStep9RunsTheAnalyticsMigrationFromTheHostToolUnderARelease(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, release string
		viaSeam       bool
	}{{"under --release", "1.2.0", true}, {"no --release", "", false}} {
		t.Run(c.name, func(t *testing.T) {
			h, r := newHost(t)
			h.Lines = []catalog.Line{{N: 1, Kind: catalog.KindBase, StartTime: base.Format(catalog.TimeLayout)},
				{N: 2, Kind: catalog.KindClickHouse, Time: base.Add(-time.Hour).Format(catalog.TimeLayout)}}
			seam := 0
			h.Releases.MigrateAnalytics = func(context.Context) error { seam++; return nil }
			h.ClickHouse = func(context.Context, catalog.Line) error { return nil }
			_ = h.RestoreOthers(context.Background(), State{BaseLine: 1, CHLine: 2, Release: c.release, Flags: []string{"clickhouse"}})
			verb := false
			for _, v := range r.verbs {
				verb = verb || v == "migrate-analytics"
			}
			if c.viaSeam && (seam != 1 || verb) || !c.viaSeam && (seam != 0 || !verb) {
				t.Fatalf("seam calls %d, verb ran %v, verbs %v", seam, verb, r.verbs)
			}
		})
	}
}
