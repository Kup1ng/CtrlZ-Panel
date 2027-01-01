package restore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// scriptRunner stands in for hostops.Runner: it records every verb of host-backup.sh and answers the psql verb from a function of the
// script on its standard input.
type scriptRunner struct {
	mu    sync.Mutex
	verbs []string
	psql  func(script string) (string, error)
	fail  map[string]bool
}

func (r *scriptRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name != "sh" || len(args) < 2 {
		return nil, errors.New("only sh <script> <verb> is run")
	}
	verb := args[1]
	r.verbs = append(r.verbs, verb)
	if r.fail[verb] {
		return nil, errors.New("failed")
	}
	if verb == "image" {
		return []byte("ctrlz-release:stub\n"), nil
	}
	if verb == "pg-image" {
		return []byte("pgimage-stub\n"), nil
	}
	return nil, nil
}

func (r *scriptRunner) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	b, _ := io.ReadAll(in)
	r.mu.Lock()
	r.verbs = append(r.verbs, args[1])
	r.mu.Unlock()
	if r.psql == nil {
		return nil, nil
	}
	out, err := r.psql(string(b))
	return []byte(out), err
}

func (r *scriptRunner) did(verb string) bool {
	for _, v := range r.verbs {
		if v == verb {
			return true
		}
	}
	return false
}

func newHost(t *testing.T) (*RealHost, *scriptRunner) {
	t.Helper()
	root := t.TempDir()
	r := &scriptRunner{}
	h := &RealHost{
		Run: r, Script: "/x/host-backup.sh", PGData: filepath.Join(root, "data"), ConfDir: filepath.Join(root, "conf"),
		Feed: filepath.Join(root, "feed"), Ops: filepath.Join(root, "ops"), PGUID: -1, SysID: "42", MemAvailable: func() (uint64, error) { return 8 << 30, nil },
		Now: func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) },
	}
	for _, d := range []string{h.PGData, h.ConfDir, h.Feed, h.Ops} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h, r
}

// P7A5-r2-1: a resume that finds a data directory in place again while the old data sits under its saved name is refused, and neither
// directory is touched (a shell `mv data name` would put the fresh cluster inside the old one).
func TestRealHostRefusesAResumeOverAPresentDataDirectory(t *testing.T) {
	h, _ := newHost(t)
	name := h.PGData + ".pre-restore-20261201T100000Z"
	if err := os.MkdirAll(filepath.Join(name, "base"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.PGData, "PG_VERSION"), []byte("18"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := h.MoveAsideData(context.Background(), name)
	if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), h.PGData) {
		t.Fatalf("a resume over a present data directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(name, "base")); err != nil {
		t.Error("the old data was touched")
	}
	if _, err := os.Stat(filepath.Join(h.PGData, "PG_VERSION")); err != nil {
		t.Error("the fresh data directory was touched")
	}
	if _, err := os.Stat(filepath.Join(name, "data")); err == nil {
		t.Error("the fresh cluster was moved into the old one")
	}
}

func TestMoveAsideRenamesAndIsIdempotent(t *testing.T) {
	h, _ := newHost(t)
	ctx := context.Background()
	if err := os.WriteFile(filepath.Join(h.PGData, "PG_VERSION"), []byte("18"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := h.PlanMoveAside(ctx)
	if err != nil || !strings.HasPrefix(name, h.PGData+".pre-restore-") {
		t.Fatalf("plan %q %v", name, err)
	}
	if err := h.MoveAsideData(ctx, name); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(name, "PG_VERSION")); err != nil {
		t.Fatal("the data is not under the new name")
	}
	if err := h.MoveAsideData(ctx, name); err != nil {
		t.Fatalf("a move that happened already is not an error: %v", err)
	}
	if n, _ := h.PlanMoveAside(ctx); n != "" {
		t.Errorf("a plan with no data directory named %q", n)
	}
	for _, bad := range []string{filepath.Join(filepath.Dir(h.PGData), "elsewhere"), filepath.Join(t.TempDir(), filepath.Base(h.PGData)+".pre-restore-x")} {
		if err := h.MoveAsideData(ctx, bad); err == nil {
			t.Errorf("a name that is not beside the data directory was accepted: %s", bad)
		}
	}
}

func TestInstallConfigReplacesTheFourFilesAndMakesTheFeed(t *testing.T) {
	h, r := newHost(t)
	for n, c := range map[string]string{"postgresql.conf": "release-conf", "pg_hba.conf": "release-hba"} {
		if err := os.WriteFile(filepath.Join(h.ConfDir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"postgresql.conf", "pg_hba.conf", "pg_ident.conf", "postgresql.auto.conf"} {
		os.WriteFile(filepath.Join(h.PGData, n), []byte("old system"), 0o600)
	}
	if err := h.InstallConfig(context.Background(), h.PGData); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"postgresql.conf": "release-conf", "pg_hba.conf": "release-hba"} {
		if b, _ := os.ReadFile(filepath.Join(h.PGData, n)); string(b) != want {
			t.Errorf("%s: %q", n, b)
		}
	}
	for _, n := range []string{"pg_ident.conf", "postgresql.auto.conf"} {
		if b, _ := os.ReadFile(filepath.Join(h.PGData, n)); strings.Contains(string(b), "old system") {
			t.Errorf("%s kept the old system's settings", n)
		}
	}
	if !r.did("feed-create") {
		t.Error("the feed was not made: req/ and out/ cannot be prepared without it (P7A5-r3-1)")
	}
	if err := h.InstallConfig(context.Background(), filepath.Join(t.TempDir(), "other")); err == nil {
		t.Error("a config was installed into a directory that is not the restore's")
	}
	os.Remove(filepath.Join(h.ConfDir, "postgresql.conf"))
	if err := h.InstallConfig(context.Background(), h.PGData); err == nil {
		t.Error("a release without postgresql.conf was accepted")
	}
}

func TestAfterPromotionReadsTheNewTimelineAndQueuesItsHistory(t *testing.T) {
	h, _ := newHost(t)
	wal := filepath.Join(h.PGData, "pg_wal")
	os.MkdirAll(wal, 0o700)
	os.WriteFile(filepath.Join(wal, "00000002.history"), []byte("1\t0/3000000\tno recovery target specified\n"), 0o600)
	os.WriteFile(filepath.Join(wal, "00000003.history"), []byte("1\t0/3000000\tx\n2\t0/5000028\ty\n"), 0o600)
	rec := Recovery{Timeline: 2}
	conf := "shared_buffers = 1GB\n" + confMarker + rec.AutoConf()
	os.WriteFile(filepath.Join(h.PGData, "postgresql.auto.conf"), []byte(conf), 0o600)
	os.WriteFile(filepath.Join(h.PGData, "recovery.signal"), nil, 0o600)
	at := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)
	pr, err := h.afterPromotion(rec, at)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Timeline != 3 || pr.ForkLSN != "0/5000028" || !pr.At.Equal(at) {
		t.Fatalf("promotion %+v", pr)
	}
	if b, _ := os.ReadFile(filepath.Join(h.PGData, "postgresql.auto.conf")); strings.Contains(string(b), "restore_command") || !strings.Contains(string(b), "shared_buffers") {
		t.Errorf("recovery settings are still in postgresql.auto.conf: %q", b)
	}
	if _, err := os.Stat(filepath.Join(h.PGData, "recovery.signal")); err == nil {
		t.Error("recovery.signal is left")
	}
	// The container ran with archive_mode off, so no `.ready` was made: without one the history file of the new timeline is never archived
	// and the next restore cannot find its way through it.
	if _, err := os.Stat(filepath.Join(wal, "archive_status", "00000003.history.ready")); err != nil {
		t.Error("the new timeline's history file is not queued for the archive")
	}
	// A server that promoted without a history file above the base's timeline is a failure, not a timeline 0.
	os.Remove(filepath.Join(wal, "00000003.history"))
	os.Remove(filepath.Join(wal, "00000002.history"))
	if _, err := h.afterPromotion(rec, at); err == nil {
		t.Error("a promotion with no history file was accepted")
	}
}

func TestReopenPurgesSQLIsOneTransactionOfTheRightTime(t *testing.T) {
	s := reopenPurgesSQL(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	if !strings.HasPrefix(s, "BEGIN;") || !strings.HasSuffix(strings.TrimSpace(s), "COMMIT;") {
		t.Error("not one transaction")
	}
	if !strings.Contains(s, "'2026-12-01 09:00:00+00'::timestamptz") {
		t.Errorf("the cutoff is not in the statement: %s", s)
	}
	for _, want := range []string{"account_erasures", "keep_analytics", "'account'"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s", want)
		}
	}
}

// fakePG answers what the real database would for the facts reader.
func fakePG(sysid string) func(string) (string, error) {
	return func(script string) (string, error) {
		switch {
		case strings.Contains(script, "pg_control_system"):
			return "sysid|" + sysid + "\n", nil
		case strings.Contains(script, "pg_attribute"):
			var b strings.Builder
			for _, s := range facts.Sources() {
				for _, c := range append([]string{"id"}, s.Cols...) {
					b.WriteString("col|" + s.Table + "|" + c + "\n")
				}
			}
			return b.String(), nil
		case strings.Contains(script, "REPEATABLE READ"):
			return "nodes|{\"id\":\"n1\"}\nschema|175\n", nil
		}
		return "", nil
	}
}

// Step 2 takes the facts from the live database when it is the system's own, pins them (0600 file, hash into restore.json by Config) and
// step 10 removes them. The stop comes first: a service that writes after the facts would be missing from them.
func TestStopServicesPinsTheFactsAndStartServicesRemovesThem(t *testing.T) {
	h, r := newHost(t)
	r.psql = fakePG("42")
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	path, sum := h.PinnedFacts()
	if path == "" || sum == "" {
		t.Fatal("nothing pinned")
	}
	if len(r.verbs) == 0 || r.verbs[0] != "svc-stop" {
		t.Fatalf("the services were not stopped first: %v", r.verbs)
	}
	f, err := facts.Load(path, sum)
	if err != nil || len(f.Rows["nodes"]) != 1 {
		t.Fatalf("pinned facts do not load: %v", err)
	}
	// A second StopServices (a run that goes on) takes new facts and leaves one file.
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ents, _ := filepath.Glob(filepath.Join(h.Ops, "facts-*.jsonl")); len(ents) != 1 {
		t.Fatalf("pinned files after a second run: %v", ents)
	}
	// A start that fails leaves the facts for the run that goes on.
	r.fail = map[string]bool{"up": true}
	if err := h.StartServices(context.Background()); err == nil {
		t.Fatal("a failed start reported success")
	}
	if p, _ := h.PinnedFacts(); p == "" {
		t.Error("the facts were removed although the services did not start")
	}
	r.fail = nil
	if err := h.StartServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ents, _ := filepath.Glob(filepath.Join(h.Ops, "facts-*.jsonl")); len(ents) != 0 || !r.did("feed-remove") {
		t.Fatalf("after a start the pinned facts are %v", ents)
	}
}

// On a new server the live database is the fresh one that `install --restore` made: its system identifier is not the catalog's, so the
// restored state is the newest one and nothing is replayed.
func TestStopServicesOnANewServerPinsNothing(t *testing.T) {
	h, r := newHost(t)
	r.psql = fakePG("999")
	var out strings.Builder
	h.Out = &out
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p, _ := h.PinnedFacts(); p != "" {
		t.Error("facts were taken from a database that is not the system's")
	}
}

func TestReplayWithoutFactsRefusesAPointInTime(t *testing.T) {
	h, r := newHost(t)
	r.psql = func(s string) (string, error) { return "head|5|abcd\n", nil }
	if _, err := h.ReplayFacts(context.Background(), State{To: "2026-12-01T09:00:00Z"}); err == nil {
		t.Fatal("a restore to a time with no facts was run")
	}
	hd, err := h.ReplayFacts(context.Background(), State{})
	if err != nil || hd.HeadID != 5 {
		t.Fatalf("a restore to the end of the WAL: %+v %v", hd, err)
	}
}

// With no facts the flags still reach the database: the step runs the facts-free transaction with them, prints its counts and says what
// only a person can repeat (T407-backup-C2; TestRestoreWithNoFactsEndsWhatWasOpen runs the statements on PostgreSQL). Mutations: the
// branch printing that nothing applies and running nothing, or running without the flags; waiting changes of number left open; an item
// dropped from the list of what to repeat, revoked nodes first of all (RESTOREFIX-S3-1).
func TestReplayWithoutFactsEndsSessionsAndClaims(t *testing.T) {
	h, r := newHost(t)
	var sent []string
	r.psql = func(s string) (string, error) {
		sent = append(sent, s)
		return "rep|sessions_ended|3|\nhead|5|abcd\n", nil
	}
	var said strings.Builder
	h.Out = &said
	if _, err := h.ReplayFacts(context.Background(), State{Flags: []string{"stale-facts:mistake"}}); err != nil {
		t.Fatal(err)
	}
	if len(sent) == 0 {
		t.Fatal("nothing was sent to the database")
	}
	for _, want := range []string{"('stale', '1')", "PERFORM pg_temp.end_sessions();", "pg_temp.release_stale_claims()", "UPDATE ctrlz.sessions SET revoked_at", "DELETE FROM ctrlz.auth_tickets;", "outcome = 'cancelled_system'", "COMMIT;"} {
		if !strings.Contains(sent[0], want) {
			t.Errorf("the script of a restore with no facts lacks %q", want)
		}
	}
	for _, want := range []string{"no facts: sessions_ended 3", "repeat by hand", "changed passwords", "disabled admins", "revoke again every node", "change of a phone number",
		"revoked invitations", "locked profiles", "cleared logs", "stricter log levels"} {
		if !strings.Contains(said.String(), want) {
			t.Errorf("the run does not say %q:\n%s", want, said.String())
		}
	}
}

func TestFlagsOfRestoreJSON(t *testing.T) {
	o := optionsOf([]string{"closing-only:mistake", "stale-facts:compromise", "clickhouse"})
	if !o.ClosingOnly || !o.Stale || o.Undelete {
		t.Fatalf("%+v", o)
	}
	if !hasFlag([]string{"clickhouse"}, "clickhouse") || hasFlag([]string{"undelete:test"}, "clickhouse") {
		t.Fatal("hasFlag")
	}
	if runtime.GOOS == "" {
		t.Skip()
	}
}

// TestReplayFactsRestartsTheLogAboveEveryHeadItKnows (9.8): step 8 ends with the restart script, whose floor is the greatest of the facts' log head, a node's
// applied sequence and the catalog's head line; with no facts it is the catalog's alone, and a failing script fails the step.
func TestReplayFactsRestartsTheLogAboveEveryHeadItKnows(t *testing.T) {
	h, r := newHost(t)
	var restart []string
	r.psql = func(s string) (string, error) {
		if strings.Contains(s, "log_restart_wanted") {
			restart = append(restart, s)
		}
		return "head|5|abcd\n", nil
	}
	h.Lines = []catalog.Line{{Kind: catalog.KindHead, Head: &catalog.HeadInfo{ConfigSeq: 700}}, {Kind: catalog.KindHead, Head: &catalog.HeadInfo{ConfigSeq: 650}}}
	if _, err := h.ReplayFacts(context.Background(), State{}); err != nil {
		t.Fatal(err)
	}
	if len(restart) != 1 || !strings.Contains(restart[0], ", 700)") || !strings.Contains(restart[0], "DELETE FROM ctrlz.config_log") {
		t.Fatalf("restart scripts: %q", restart)
	}
	r.psql = func(s string) (string, error) {
		if strings.Contains(s, "log_restart_wanted") {
			return "", errors.New("exit 3")
		}
		return "head|5|abcd\n", nil
	}
	if _, err := h.ReplayFacts(context.Background(), State{}); err == nil {
		t.Fatal("a refused restart script did not fail the step")
	}
}

// C1-r1-1: a step 2 that repeats after step 3 stopped postgres keeps the pinned file, since the stopped database cannot answer and the file
// is the only copy of the facts. Before the fix the repeat deleted the file first and then failed on the dead database.
func TestARepeatedStopServicesOnAStoppedDatabaseKeepsThePinnedFacts(t *testing.T) {
	h, r := newHost(t)
	r.psql = fakePG("42")
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	path, sum := h.PinnedFacts()
	// Postgres is stopped (step 3), and a new process resumes with what restore.json holds.
	r.psql = func(string) (string, error) { return "", errors.New("down") }
	h2 := *h
	h2.pinned, h2.pinnedSHA = "", ""
	h2.ResumeFacts(path, sum, false, true)
	if err := h2.StopServices(context.Background()); err != nil {
		t.Fatalf("the resume failed: %v", err)
	}
	if p, s := h2.PinnedFacts(); p != path || s != sum {
		t.Fatalf("the resume names %q, want the first run's file", p)
	}
	if _, err := facts.Load(path, sum); err != nil {
		t.Fatalf("the pinned file is gone or changed: %v", err)
	}
	// A database that does not answer while step 3 has not begun is still an error, and the file stays.
	h3 := *h
	h3.ResumeFacts(path, sum, false, false)
	if err := h3.StopServices(context.Background()); err == nil {
		t.Fatal("a database that is down before step 3 was taken for a resume")
	}
	if _, err := facts.Load(path, sum); err != nil {
		t.Fatalf("a refused repeat deleted the file: %v", err)
	}
	// A pinned file that changed is not kept.
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h4 := *h
	h4.ResumeFacts(path, sum, false, true)
	if err := h4.StopServices(context.Background()); err == nil {
		t.Fatal("a changed pinned file was kept")
	}
}

// The first run of a new server decided that there are no facts; a resume with the database stopped keeps that decision.
func TestARepeatedStopServicesOnANewServerKeepsNoFacts(t *testing.T) {
	h, r := newHost(t)
	r.psql = func(string) (string, error) { return "", errors.New("down") }
	h.ResumeFacts("", "", true, true)
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p, _ := h.PinnedFacts(); p != "" {
		t.Error("facts appeared from nowhere")
	}
}

// C1-r2-2 and C1-r2-5: after step 3 moved the data aside, a service restart may initialise a fresh cluster that answers with a new system
// identifier. A repeated step 2 must not take that for "a new server" and delete the pinned facts, the only copy of what happened after the point.
func TestARepeatedStopServicesOverAFreshClusterKeepsThePinnedFacts(t *testing.T) {
	h, r := newHost(t)
	r.psql = fakePG("42")
	if err := h.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	path, sum := h.PinnedFacts()
	r.psql = fakePG("9999") // the fresh cluster
	h2 := *h
	h2.pinned, h2.pinnedSHA = "", ""
	h2.ResumeFacts(path, sum, false, true)
	if err := h2.StopServices(context.Background()); err != nil {
		t.Fatalf("the resume failed: %v", err)
	}
	if p, s := h2.PinnedFacts(); p != path || s != sum {
		t.Fatalf("the resume names %q, want the first run's file", p)
	}
	if _, err := facts.Load(path, sum); err != nil {
		t.Fatalf("a fresh cluster made the repeat delete the pinned file: %v", err)
	}
	// The first run's decision that there are no facts stands too.
	h3 := *h
	h3.ResumeFacts("", "", true, true)
	if err := h3.StopServices(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p, _ := h3.PinnedFacts(); p != "" {
		t.Error("facts appeared from nowhere")
	}
	// A changed file is refused, and is not deleted by the step.
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h4 := *h
	h4.ResumeFacts(path, sum, false, true)
	if err := h4.StopServices(context.Background()); err == nil {
		t.Fatal("a changed pinned file was kept")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the refused repeat deleted the file: %v", err)
	}
}

// TestInstallConfigRefusesTooLittleMemoryForTheFeedAfterTheStackStopped (C1R-SEC-r1-5): the hard memory check is made where the tmpfs is mounted, at step 5, and
// a refusal leaves the feed unmade. Mutation: dropping the check makes the feed-create verb run on 1 GiB.
func TestInstallConfigRefusesTooLittleMemoryForTheFeedAfterTheStackStopped(t *testing.T) {
	h, r := newHost(t)
	os.WriteFile(filepath.Join(h.ConfDir, "postgresql.conf"), []byte("c"), 0o600)
	os.WriteFile(filepath.Join(h.ConfDir, "pg_hba.conf"), []byte("h"), 0o600)
	h.MemAvailable = func() (uint64, error) { return 1 << 30, nil }
	err := h.InstallConfig(context.Background(), h.PGData)
	if err == nil || !strings.Contains(err.Error(), "memory") || r.did("feed-create") {
		t.Fatalf("1 GiB: %v, feed made %v", err, r.did("feed-create"))
	}
	h.MemAvailable = func() (uint64, error) { return 0, errors.New("x") }
	if err := h.InstallConfig(context.Background(), h.PGData); err == nil {
		t.Fatal("an unmeasurable memory passed")
	}
	h.MemAvailable = func() (uint64, error) { return FeedMemory, nil }
	if err := h.InstallConfig(context.Background(), h.PGData); err != nil || !r.did("feed-create") {
		t.Fatalf("exactly 2 GiB: %v", err)
	}
}

// TestOwnDatabaseIsTrueOnlyForTheCatalogsSystem (R6-1): the preflight judges the facts by the live database only when its system identifier is the catalog's. A
// fresh cluster of a new server, and a database that does not answer, are not.
func TestOwnDatabaseIsTrueOnlyForTheCatalogsSystem(t *testing.T) {
	h, r := newHost(t)
	ctx := context.Background()
	r.psql = fakePG("42")
	if !h.OwnDatabase(ctx) {
		t.Error("the system's own database was not recognised")
	}
	r.psql = fakePG("999")
	if h.OwnDatabase(ctx) {
		t.Error("a fresh cluster with another identifier was taken for the system's own")
	}
	r.psql = func(string) (string, error) { return "", errors.New("down") }
	if h.OwnDatabase(ctx) {
		t.Error("a database that does not answer was taken for the system's own")
	}
	h.SysID = ""
	r.psql = fakePG("42")
	if h.OwnDatabase(ctx) {
		t.Error("a host that knows no system identifier recognised a database")
	}
}
