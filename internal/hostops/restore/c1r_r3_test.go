package restore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// Tests of the third review round of package C1R (R2-5, C1R-SEC-r2-3).

// TestSkipClickHouseEndsStep9OfAnOpenRestore (R2-6): the way out of a step 9 that cannot finish. The flag turns `clickhouse` into a recorded skip and clears the
// chosen set; it is refused after step 9, and for a restore that never asked for ClickHouse. Mutation: leaving the clickhouse flag fails the first check.
func TestSkipClickHouseEndsStep9OfAnOpenRestore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "restore.json")
	if err := Save(p, State{Step: 8, Flags: []string{"clickhouse", "closing-only:mistake"}, CHLine: 77}); err != nil {
		t.Fatal(err)
	}
	if _, err := SkipClickHouse(p, "mistake"); err != nil {
		t.Fatal(err)
	}
	st, _ := Load(p)
	if hasFlag(st.Flags, "clickhouse") || !hasFlag(st.Flags, "skip-clickhouse") || !hasFlag(st.Flags, "closing-only") || st.CHLine != 0 {
		t.Fatalf("%+v", st)
	}
	if _, err := SkipClickHouse(p, "mistake"); err == nil {
		t.Error("a second skip passed: there is nothing left to skip")
	}
	if err := Save(p, State{Step: 9, Flags: []string{"clickhouse"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := SkipClickHouse(p, "mistake"); err == nil {
		t.Error("a skip after step 9 passed")
	}
	if _, err := SkipClickHouse(filepath.Join(t.TempDir(), "none.json"), "mistake"); err == nil {
		t.Error("a skip with no restore passed")
	}
}

// With the flag skipped, RestoreOthers touches no ClickHouse verb and judges the purges by the base.
func TestRestoreOthersAfterASkipRunsNoClickHouseVerb(t *testing.T) {
	h, r := newHost(t)
	h.Lines = []catalog.Line{{N: 1, Kind: catalog.KindBase, StartTime: "2026-12-01T10:00:00Z"}}
	h.Run.(*scriptRunner).psql = func(string) (string, error) { return "", nil }
	_ = h.RestoreOthers(context.Background(), State{BaseLine: 1, Flags: []string{"skip-clickhouse:mistake"}})
	for _, v := range r.verbs {
		if v == "ch-up" || v == "migrate-analytics" {
			t.Fatalf("a ClickHouse verb ran after the skip: %v", r.verbs)
		}
	}
}

// TestPlaceRootRefusesWhatTheInstalledRootDoesNotProve (C1R-SEC-r2-3): the object's root is placed only when the installed root proves it. A root that is not
// one, no installed root, the same root, an older root that differs, and a newer one without its envelope leave the installed file as it is, with a reason.
func TestPlaceRootRefusesWhatTheInstalledRootDoesNotProve(t *testing.T) {
	dir := t.TempDir()
	write := func(v uint64) []byte {
		b, err := trust.EncodeRoot(&signv1.Root{Version: v, Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{[]byte("0123456789abcdef")}}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	set := func(b []byte) *SecretsSet {
		return &SecretsSet{Entries: entriesOf(map[string][]byte{"trust/root.json": b})}
	}
	if placed, note, err := placeRoot(dir, set([]byte("{"))); placed || err != nil || !strings.Contains(note, "not a root") {
		t.Fatalf("junk: %v %q %v", placed, note, err)
	}
	if placed, note, _ := placeRoot(dir, set(write(2))); placed || !strings.Contains(note, "no installed root") {
		t.Fatalf("no installed root: %v %q", placed, note)
	}
	inst := write(2)
	if err := os.WriteFile(filepath.Join(dir, trust.RootFile), inst, 0o644); err != nil {
		t.Fatal(err)
	}
	if placed, note, _ := placeRoot(dir, set(inst)); placed || note != "" {
		t.Fatalf("the same root: %v %q", placed, note)
	}
	if placed, note, _ := placeRoot(dir, set(write(1))); placed || !strings.Contains(note, "not older") {
		t.Fatalf("an older root: %v %q", placed, note)
	}
	if placed, note, _ := placeRoot(dir, set(write(3))); placed || !strings.Contains(note, "lacks the envelope") {
		t.Fatalf("a newer root with no envelope: %v %q", placed, note)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, trust.RootFile)); !bytes.Equal(got, inst) {
		t.Fatal("the installed root changed")
	}
}

// TestVersionsJSONNeverLowersWhatTheHostHas: node and os_debs are the greater of the two, the panel version stays the host's own, and a file with an unknown
// field is left out with its name printed.
func TestVersionsJSONNeverLowersWhatTheHostHas(t *testing.T) {
	r := newSecretsRig(t)
	if err := os.MkdirAll(r.cfg.Trust, 0o755); err != nil {
		t.Fatal(err)
	}
	cur, _ := json.Marshal(trust.Versions{Panel: "1.4.0", Node: 9, OSDebs: 2})
	wf(t, filepath.Join(r.cfg.Trust, trust.VersionsFile), string(cur), 0o644)
	obj, _ := json.Marshal(trust.Versions{Panel: "1.2.0", Node: 7, OSDebs: 5})
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"trust/versions.json": obj})}, 3)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	got, err := trust.ReadVersions(r.cfg.Trust)
	if err != nil || got.Panel != "1.4.0" || got.Node != 9 || got.OSDebs != 5 {
		t.Fatalf("%+v %v", got, err)
	}
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"trust/versions.json": []byte(`{"panel":"1","extra":1}`)})}, 4)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.out.String(), "trust/versions.json") {
		t.Errorf("the refused file is not named: %q", r.out.String())
	}
}

// TestCanariesStayOutOfThePlacingAndTheRehearsalRig (C1R-SEC-r2-3): every program that the secrets placing, the key lines and the rehearsal rig start fails with
// the canaries on its output; no error and no output line holds one, and the passwords of the rig are in no error either.
func TestCanariesStayOutOfThePlacingAndTheRehearsalRig(t *testing.T) {
	r := newSecretsRig(t)
	run := &argRunner{do: func([]string) ([]byte, error) {
		return []byte(strings.Join(canaries, " ")), &hostops.ExitError{Name: "sh", Code: 1}
	}}
	r.h.Run = run
	r.h.RehearsalScript = "/x/host-rehearsal.sh"
	r.h.RehearsalDir = t.TempDir()
	for _, d := range []string{"pw", "secrets"} {
		if err := os.MkdirAll(filepath.Join(r.h.RehearsalDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	set := fullSet()
	set.Entries["secrets/kek_sms_cred"] = secret.NewBytes([]byte(keyText("sms_cred", 1, 2)))
	r.setOpen(set, 9)
	reh := r.h.ForRehearsal()
	ctx := context.Background()
	errs := map[string]error{}
	_, errs["PlaceSecrets"] = r.h.PlaceSecrets(ctx, State{}, SecretsNew)
	_, errs["RestoreKeyLines"] = r.h.RestoreKeyLines(ctx)
	errs["RehearsalStart"] = reh.RehearsalStart(ctx)
	errs["RehearsalRun"] = reh.RehearsalRun(ctx, "migrate", nil)
	errs["SweepRehearsal"] = reh.SweepRehearsal(ctx)
	_, _, errs["RehearsalKeyFiles"] = reh.RehearsalKeyFiles(ctx, "")
	for name, err := range errs {
		if err != nil {
			if c := hasCanary(err.Error()); c != "" {
				t.Errorf("%s: the error holds %q: %v", name, c, err)
			}
		}
	}
	if c := hasCanary(r.out.String()); c != "" || strings.Contains(r.out.String(), markerValue) {
		t.Errorf("the output holds a canary or a secret: %q", c)
	}
}

// secretsFake is the fake host of the run tests with the secrets seam, so a kill can land between the placing and the rest (R2-5).
type secretsFake struct {
	*fakeHost
	placed int
}

func (h *secretsFake) SecretsMode(context.Context, State) (SecretsMode, []string, error) {
	return SecretsReplace, nil, nil
}

func (h *secretsFake) PlaceSecrets(context.Context, State, SecretsMode) (Placed, error) {
	h.placed++
	return Placed{Mode: SecretsReplace, Line: 5, Files: 2}, h.rec("secrets")
}

// TestKillAfterThePlacingAndRunAgain extends the kill test of 13.2 X6 to the secrets step: a restore with `secrets` that dies right after the files were
// placed resumes, places again (the placing is a replace and repeats), finishes at step 10 with one restore line, and records the line of the object.
func TestKillAfterThePlacingAndRunAgain(t *testing.T) {
	r := newRunRig(t)
	sf := &secretsFake{fakeHost: r.host}
	r.cfg.Host = sf
	r.cfg.ServerRepo = r.repo
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay", "secrets"})
	if err != nil {
		t.Fatal(err)
	}
	r.host.killAt = "secrets"
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the run was not killed")
			}
		}()
		_ = r.cfg.Run(ctx, p, r.lines)
	}()
	r.host.killAt = ""
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatalf("the run after the kill: %v", err)
	}
	st, _ := Load(Path(r.cfg.Ops))
	if st.Step != 10 || st.FinishedAt == "" || !st.Secrets || st.SecretsLine != 5 || sf.placed != 2 {
		t.Fatalf("%+v placed %d", st, sf.placed)
	}
}

// TestStartMakesTheRunIDAndTheUntilTime (R2-5, R2-7): the id of the ops_runs row is made once by Start, and the time the restored state is judged at is the
// target when one was given and the end of the chosen window otherwise.
func TestStartMakesTheRunIDAndTheUntilTime(t *testing.T) {
	r := newRunRig(t)
	r.cfg.NewRunID = func() string { return "run-1" }
	if _, err := r.cfg.Start(context.Background(), r.in, []string{"no-replay"}); err != nil {
		t.Fatal(err)
	}
	st, _ := Load(Path(r.cfg.Ops))
	if st.RunID != "run-1" || st.Until == "" {
		t.Fatalf("%+v", st)
	}
}

// TestTheCatalogWriterIsOpenedAfterTheSecretsArePlaced (R2-5, "writer late"): on a new server sign.key arrives in step 4, so a writer opened when the command
// starts would sign with nothing. It is opened once, by step 10, never before the placing.
func TestTheCatalogWriterIsOpenedAfterTheSecretsArePlaced(t *testing.T) {
	r := newRunRig(t)
	sf := &secretsFake{fakeHost: r.host}
	r.cfg.Host = sf
	r.cfg.ServerRepo = r.repo
	w := r.cfg.Writer
	r.cfg.Writer = nil
	opened := 0
	r.cfg.OpenWriter = func() (*catalog.Writer, error) {
		if sf.placed == 0 {
			t.Error("the writer was opened before the secrets were placed")
		}
		opened++
		return w, nil
	}
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay", "secrets"})
	if err != nil {
		t.Fatal(err)
	}
	if opened != 0 {
		t.Fatal("Start opened the writer")
	}
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if opened != 1 {
		t.Fatalf("the writer was opened %d times", opened)
	}
}

// gapLines are n valid catalog lines (kind gap) and their text, one monthly file a line, for the tests of copyCatalog.
func gapLines(t *testing.T, n int) (lines []catalog.Line, rows []string) {
	t.Helper()
	prev := strings.Repeat("0", 64)
	for i := 1; i <= n; i++ {
		l := catalog.Line{N: int64(i), Prev: prev, Kind: catalog.KindGap, Time: "2026-12-01T10:00:00Z", SysID: "1", Reason: "test", Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}
		b, err := l.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := catalog.ParseLine(b); err != nil {
			t.Fatalf("the test's line is not valid: %v", err)
		}
		lines, rows = append(lines, l), append(rows, string(b)+"\n")
		prev = strings.Repeat("a", 63) + strconv.Itoa(i)
	}
	return lines, rows
}

// TestCopyCatalogRefusesFilesThatChangedAfterTheVerification (C1R-SEC-r2-4): the files are read again at the copy, and what does not parse to the verified
// lines, in order, is never copied, whether a line was changed, added or dropped. Mutation: copying without the comparison fails all three.
func TestCopyCatalogRefusesFilesThatChangedAfterTheVerification(t *testing.T) {
	lines, rows := gapLines(t, 2)
	mk := func(a, b string) (string, string) {
		from, to := t.TempDir(), t.TempDir()
		wf(t, filepath.Join(from, "catalog-202611.jsonl"), a, 0o640)
		wf(t, filepath.Join(from, "catalog-202612.jsonl"), b, 0o640)
		return from, to
	}
	from, to := mk(rows[0], rows[1])
	if n, _, err := copyCatalog(from, to, lines, false); err != nil || n != 2 {
		t.Fatalf("the verified files: %d %v", n, err)
	}
	for name, c := range map[string][2]string{
		"changed": {rows[0], strings.Replace(rows[1], `"reason":"test"`, `"reason":"edit"`, 1)},
		"added":   {rows[0], rows[1] + rows[1]},
		"dropped": {rows[0], ""},
	} {
		from, to := mk(c[0], c[1])
		if n, _, err := copyCatalog(from, to, lines, false); err == nil || n != 0 {
			t.Errorf("%s: copied %d, %v", name, n, err)
		}
		if names, _ := catalog.ListFiles(to); len(names) != 0 {
			t.Errorf("%s: files were written: %v", name, names)
		}
	}
	if _, _, err := copyCatalog(from, t.TempDir(), nil, false); err == nil {
		t.Error("a copy with no verified lines passed")
	}
}
