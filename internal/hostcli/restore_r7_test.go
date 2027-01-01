package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// Tests of the fixes of the round 6 review of lane C1R: the end-to-end paths of --last (the anchor reaches restore.json, a resume after the restore's own WAL
// drain, the repository the writer appends to, tenant and rehearse), the stale-facts rule on a new server, and the disk of step 4. They drive restoreFull and the
// other commands over a real signed catalog that has a base and a WAL line, so Choose and VerifyObjects run for real.

var r7Now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// r7Chain is a signed catalog of two owner lines (a base and the WAL segment 3 of timeline 1), with real objects, in repo.
type r7Chain struct {
	t      *testing.T
	repo   string
	vk     string
	w      *catalog.Writer
	now    time.Time // the clock of the writer
	anchor string    // LINE:HASH of the last owner line
	walAt  time.Time
}

func r7Put(t *testing.T, repo, rel string, body []byte) (size int64, sum string) {
	t.Helper()
	p := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, body, 0o640); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(body)
	return int64(len(body)), hex.EncodeToString(h[:])
}

func newR7Chain(t *testing.T, repo string) *r7Chain {
	t.Helper()
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	s, err := catalog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &r7Chain{t: t, repo: repo, now: r7Now.Add(-3 * time.Hour)}
	c.w = &catalog.Writer{Dir: repo, Signer: s, Lock: &r6Lock{}, Now: func() time.Time { return c.now }, Mode: 0o640}
	c.vk = filepath.Join(t.TempDir(), "verify.pub")
	if err := os.WriteFile(c.vk, []byte(s.PublicText()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rcpt := strings.Repeat("ab", 32)
	const sys = "7512345678901234567"
	at := func(d time.Duration) string { return c.now.Add(d).UTC().Format(catalog.TimeLayout) }
	size, sum := r7Put(t, repo, "base/base-20261201T090000Z-1.zst.age", []byte("base object"))
	if _, err := c.w.Append(context.Background(), catalog.Line{Kind: catalog.KindBase, Name: "base-20261201T090000Z-1.zst.age", Size: size, SHA256: sum, SysID: sys, Rcpt: rcpt,
		Timeline: 1, StartLSN: "0/3000028", EndLSN: "0/3000100", StartTime: at(-2 * time.Second), EndTime: at(0), Time: at(0), PGVersion: "18.7", Migration: 138, Release: "1.0.0",
		Counts: &catalog.Counts{AdminUsers: 1, Plans: 1, Tenants: 1, Users: 1, AuditLog: 1}}); err != nil {
		t.Fatal(err)
	}
	c.now = c.now.Add(time.Minute)
	c.walAt = c.now
	c.wal(3, "wal three")
	files, err := catalog.ReadFiles(repo)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := catalogKeys(c.vk)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, keys, nil)
	if err != nil || len(chain.Lines) != 2 {
		t.Fatalf("the test's chain: %v", err)
	}
	c.anchor = "2:" + chain.Hashes[1]
	return c
}

func catalogKeys(vk string) ([]ed25519.PublicKey, error) {
	b, err := os.ReadFile(vk)
	if err != nil {
		return nil, err
	}
	return catalog.ParseVerifyKeys(b)
}

// baseEnd is the end of the chain's one base. The chain holds no segment after the base's own, so as --to it is the point restore of
// that base, and it is the one time of this chain a restore to a time can be asked for.
func (c *r7Chain) baseEnd() string {
	return c.walAt.Add(-time.Minute).UTC().Format(catalog.TimeLayout)
}

// wal appends a WAL line of timeline 1 for segment seg with its object, signed by the writer's key.
func (c *r7Chain) wal(seg uint64, body string) {
	c.t.Helper()
	name := fmt.Sprintf("%08X%08X%08X", 1, seg>>8, seg&0xFF) + ".zst.age"
	size, sum := r7Put(c.t, c.repo, "wal/00000001/"+name, []byte(body))
	p := sha256.Sum256([]byte(body))
	if _, err := c.w.Append(context.Background(), catalog.Line{Kind: catalog.KindWAL, Name: name, Size: size, SHA256: sum, SysID: "7512345678901234567", Rcpt: strings.Repeat("ab", 32),
		Timeline: 1, Plain: hex.EncodeToString(p[:]), Time: c.now.UTC().Format(catalog.TimeLayout)}); err != nil {
		c.t.Fatal(err)
	}
}

// head appends an object-less head line after the owner's last one, which a thief with sign.key can write.
func (c *r7Chain) head() {
	c.t.Helper()
	c.now = c.now.Add(time.Hour)
	if _, err := c.w.Append(context.Background(), catalog.Line{Kind: catalog.KindHead, SysID: "7512345678901234567", Head: &catalog.HeadInfo{ConfigSeq: 1, AuditID: 1}}); err != nil {
		c.t.Fatal(err)
	}
}

// r7Host stops a restore at step 3: it drains (and may add a WAL line, as the real archive run does) and then cannot plan the move.
type r7Host struct {
	restore.Host
	data           string
	owner          bool
	onDrain        func()
	drains, planed int
}

func (h *r7Host) DataDir() string                    { return h.data }
func (h *r7Host) WorkDir() string                    { return filepath.Join(filepath.Dir(h.data), "work") }
func (h *r7Host) StopServices(context.Context) error { return nil }
func (h *r7Host) OwnDatabase(context.Context) bool   { return h.owner }
func (h *r7Host) PlanMoveAside(context.Context) (string, error) {
	h.planed++
	return "", errors.New("the test stops here")
}
func (h *r7Host) DrainWAL(context.Context) error {
	h.drains++
	if h.onDrain != nil {
		h.onDrain()
	}
	return nil
}

type r7Run struct {
	code  int
	out   string
	err   string
	built int // lines the host was made from, -1 when no host was built
}

// r7Full runs restoreFull itself on the flags in args with the host of the test and a clock of r7Now.
func r7Full(t *testing.T, e Env, h restore.Host, args ...string) r7Run {
	t.Helper()
	var out, errb bytes.Buffer
	e.Stdout, e.Stderr, e.Stdin = &out, &errb, strings.NewReader("")
	e.Now = func() time.Time { return r7Now }
	rf, c := parseRestoreFull(e, args)
	if rf == nil {
		t.Fatalf("flags %v: exit %d", args, c)
	}
	res := r7Run{built: -1}
	d := RestoreDeps{
		Host: func(_ *backup.Env, lines []catalog.Line, _ io.Writer) restore.Host {
			res.built = len(lines)
			return h
		},
		Identities: func(string, io.Reader) ([]age.Identity, error) { return nil, nil },
		Preflight: PreflightDeps{
			FreeBytes:    func(string) (uint64, error) { return 500 << 30, nil },
			MemAvailable: func() (uint64, error) { return 8 << 30, nil },
			MemTotal:     func() (uint64, error) { return 16 << 30, nil },
		},
	}
	res.code = restoreFull(context.Background(), e, d, rf)
	res.out, res.err = out.String(), errb.String()
	return res
}

// r7Confirm reads the text a run asks to be typed back from its refusal.
func r7Confirm(t *testing.T, res r7Run) string {
	t.Helper()
	_, rest, ok := strings.Cut(res.err, "--confirm ")
	if !ok {
		t.Fatalf("no confirm text asked for: %q", res.err)
	}
	return strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
}

func r7Typed(c *r7Chain) string { return c.walAt.Add(5 * time.Minute).UTC().Format(catalog.TimeLayout) }

// TestAnchoredRestoreKeepsItsAnchorAndResumesAfterItsOwnDrain (R6-3, C1R-SEC-r1-1, C1R-SEC-r1-2): `restore full --last` in place, through restoreFull itself.
// The anchor typed reaches restore.json; step 3's WAL drain adds a signed WAL line and its object after the anchor, as the real archive run does; the run stops
// there; and the resume without the flag verifies the same cut chain and reaches Run again. Mutations: deleting `Last: formatLast(last)` from the Config leaves
// restore.json with no anchor (first assertion) and the resume reads three lines; the old Verify refused the drained object as "an object has no line" and the
// resume never built a host (built stays -1).
func TestAnchoredRestoreKeepsItsAnchorAndResumesAfterItsOwnDrain(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	host := &r7Host{data: t.TempDir()}
	host.onDrain = func() {
		if host.drains == 1 {
			c.now = c.now.Add(time.Minute)
			c.wal(4, "wal four, archived by the restore's own drain")
		}
	}
	base := []string{"--last", c.anchor, "--verify-key", c.vk, "--last-worked", r7Typed(c)}
	ask := r7Full(t, e, host, base...)
	if ask.code != ExitUsage {
		t.Fatalf("the plan was not asked to be confirmed: %+v", ask)
	}
	if !strings.Contains(ask.out, "0 lines after line 2") {
		t.Errorf("the anchor's left-out line is not printed: %q", ask.out)
	}
	run := r7Full(t, e, host, append(base, "--confirm", r7Confirm(t, ask))...)
	if run.code != ExitFailed || host.drains != 1 || host.planed != 1 {
		t.Fatalf("the first run: exit %d, %d drains, %d plans: %q", run.code, host.drains, host.planed, run.err)
	}
	st, err := restore.Load(restore.Path(ops))
	if err != nil || st.Last != c.anchor {
		t.Fatalf("restore.json holds the anchor %q, want %q (%v)", st.Last, c.anchor, err)
	}
	// The drain made an object and a line after the anchor.
	if files, _ := catalog.ReadFiles(c.repo); bytes.Count(bytes.Join(files, nil), []byte("\n")) != 3 {
		t.Fatalf("the drain did not append its line")
	}
	res := r7Full(t, e, host, "--resume", "--verify-key", c.vk)
	if strings.Contains(res.err, "no line") || res.built != 2 || host.drains != 2 {
		t.Fatalf("the resume: built %d lines, %d drains: %q", res.built, host.drains, res.err)
	}
	if !strings.Contains(res.out, "1 lines after line 2 and 1 objects") {
		t.Errorf("the resume does not say what it left out: %q", res.out)
	}
	// An object that no line names at all is still refused, with the anchor.
	r7Put(t, c.repo, "wal/00000001/00000001000000000000000F.zst.age", []byte("nobody names me"))
	if res := r7Full(t, e, host, "--resume", "--verify-key", c.vk); res.code != ExitFailed || !strings.Contains(res.err, "an object has no line") {
		t.Fatalf("an unnamed object: exit %d %q", res.code, res.err)
	}
}

// TestStaleFactsAreJudgedByTheLiveDatabaseOnlyWhenItIsOurs (R6-1): a new server has a fresh cluster that `install --restore` made, with another system identifier. The
// facts are then as old as the archived WAL (3 hours here), and a last-worked time of 10 minutes ago needs --stale-facts. Only a database that answers with the
// catalog's identifier is "now". Mutation: the old default stat'ed PG_VERSION, which a fresh cluster has too, so `now` judged it and the run went on to the confirm.
func TestStaleFactsAreJudgedByTheLiveDatabaseOnlyWhenItIsOurs(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	typed := r7Now.Add(-10 * time.Minute).Format(catalog.TimeLayout)
	args := []string{"--verify-key", c.vk, "--last-worked", typed}

	fresh := &r7Host{data: t.TempDir(), owner: false}
	if res := r7Full(t, e, fresh, args...); res.code != ExitFailed || !strings.Contains(res.err, "stale") || !strings.Contains(res.err, "nothing was changed") {
		t.Fatalf("a fresh cluster of a new server: exit %d %q", res.code, res.err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal wrote restore.json")
	}
	if res := r7Full(t, e, fresh, append(args, "--stale-facts", "mistake")...); res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("with --stale-facts: exit %d %q", res.code, res.err)
	}
	own := &r7Host{data: t.TempDir(), owner: true}
	if res := r7Full(t, e, own, args...); res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("the system's own live database: exit %d %q", res.code, res.err)
	}
}

// TestAnchoredRestoreDoesNotSignOnTopOfLinesTheAnchorLeftOut (C1R-SEC-r1-3): the restore line and the base after it are appended to the repository of this server.
// In place, a repository that holds a line after the anchor (a forged restore or key line) is refused before restore.json is written; with --repo, so is a server
// repository that holds a chain of its own that this run never verified. A server repository with no catalog is seeded, and the run goes on to the confirm.
func TestAnchoredRestoreDoesNotSignOnTopOfLinesTheAnchorLeftOut(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	c.head() // line 3, after the anchor on line 2
	host := &r7Host{data: t.TempDir()}
	res := r7Full(t, e, host, "--last", c.anchor, "--verify-key", c.vk, "--last-worked", r7Typed(c))
	if res.code != ExitFailed || !strings.Contains(res.err, "holds 1 lines after --last") {
		t.Fatalf("in place over a line after the anchor: exit %d %q", res.code, res.err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a refusal wrote restore.json")
	}
	// The same chain given as --repo, with a server repository of its own chain: refused.
	e2, _ := restoreEnv(t)
	off := t.TempDir()
	oc := newR7Chain(t, filepath.Join(off, "repo"))
	oc.head()
	if err := os.MkdirAll(e2.Backup.Paths.Repo, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e2.Backup.Paths.Repo, "catalog-202612.jsonl"), []byte("{}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	res = r7Full(t, e2, host, "--last", oc.anchor, "--repo", oc.repo, "--verify-key", oc.vk, "--last-worked", r7Typed(oc))
	if res.code != ExitFailed || !strings.Contains(res.err, "catalog of its own") {
		t.Fatalf("--repo over a server repository with a chain: exit %d %q", res.code, res.err)
	}
	// With no catalog in the server repository the run goes on (the copy of step 4 will cut it at the anchor).
	e3, _ := restoreEnv(t)
	res = r7Full(t, e3, host, "--last", oc.anchor, "--repo", oc.repo, "--verify-key", oc.vk, "--last-worked", r7Typed(oc))
	if res.code != ExitUsage || !strings.Contains(res.err, "--confirm") {
		t.Fatalf("--repo with an empty server repository: exit %d %q", res.code, res.err)
	}
}

// TestResumeUnderAnchorOfARunWithNoneSaysWhatToDo (R6-7): the refusal names the way out, which for a restore.json written before the anchor was kept in it is to abort
// or start again.
func TestResumeUnderAnchorOfARunWithNoneSaysWhatToDo(t *testing.T) {
	a, _ := parseLast("4:" + strings.Repeat("d", 64))
	_, err := resumeAnchor("", a)
	if err == nil || !strings.Contains(err.Error(), "restore abort") || !strings.Contains(err.Error(), "did not keep it") {
		t.Fatalf("%v", err)
	}
}

// TestMemoryIsAWarningInThePreflight (C1R-SEC-r1-5): the preflight runs while the stack holds its memory, so low memory is a note and not a refusal; step 5 makes
// the hard check (restore.TestInstallConfigRefusesTooLittleMemoryForTheFeedAfterTheStackStopped).
func TestMemoryIsAWarningInThePreflight(t *testing.T) {
	now := r7Now
	p := restore.Plan{Newest: now.Add(-time.Hour), To: now.Add(-time.Hour), Base: catalog.Line{N: 3, Size: 1 << 20}}
	d := okDeps(false)
	d.MemAvailable = func() (uint64, error) { return 1 << 30, nil }
	if pr := preflightProblems(p, d, now, now.Add(-time.Hour), false); len(pr) != 0 {
		t.Fatalf("low memory refused the preflight: %v", pr)
	}
	if n := memoryNote(d); !strings.Contains(n, "1024 MiB") || !strings.Contains(n, "step 5") {
		t.Fatalf("note %q", n)
	}
	d.MemAvailable = func() (uint64, error) { return 8 << 30, nil }
	if n := memoryNote(d); n != "" {
		t.Fatalf("enough memory gave a note: %q", n)
	}
}

// TestAMachineTooSmallForTheFeedIsRefusedBeforeAnythingStops (C1R-R2-4, C1R-SEC-r2-4): what is free changes while the stack runs, so the preflight only warns about
// it, but the total memory of the machine does not: below the feed plus a margin no restore can run, and finding that out at step 5 would leave the data moved and
// `restore abort` refused. A total that cannot be measured is no refusal. Mutation: dropping the check lets a 2 GiB machine reach the confirm.
func TestAMachineTooSmallForTheFeedIsRefusedBeforeAnythingStops(t *testing.T) {
	now := r7Now
	p := restore.Plan{Newest: now.Add(-time.Hour), To: now.Add(-time.Hour), Base: catalog.Line{N: 3, Size: 1 << 20}}
	d := okDeps(false)
	d.MemTotal = func() (uint64, error) { return 2 << 30, nil }
	if pr := preflightProblems(p, d, now, now.Add(-time.Hour), false); !strings.Contains(problemsText(pr), "memory: this machine has 2048 MiB") {
		t.Fatalf("a 2 GiB machine: %v", pr)
	}
	d.MemTotal = func() (uint64, error) { return preflightMemory + memoryMargin, nil }
	if pr := preflightProblems(p, d, now, now.Add(-time.Hour), false); len(pr) != 0 {
		t.Fatalf("exactly enough: %v", pr)
	}
	d.MemTotal = func() (uint64, error) { return 0, errors.New("not measured") }
	if pr := preflightProblems(p, d, now, now.Add(-time.Hour), false); len(pr) != 0 {
		t.Fatalf("an unmeasured total refused: %v", pr)
	}
}

// A restore under an older release runs that release's ClickHouse migrations, which do not make again a view that a cut run of a newer
// release dropped: the run says so (J46-host1-4). Mutations: no line at all; a line when the release in use is the one that was cut,
// whose own migrations just ran; the target of a rollback named in place of the release it left.
func TestARestoreUnderAnOlderReleaseTellsOfACutClickHouseMigration(t *testing.T) {
	for name, c := range map[string]struct {
		st   *hostops.UpgradeState
		cur  string
		told bool
	}{
		"a cut upgrade":           {&hostops.UpgradeState{Kind: "upgrade", From: "26.11.0", To: "26.12.0", MigrateStarted: true, AnalyticsStarted: true}, "26.11.0", true},
		"a cut upgrade, rolled":   {&hostops.UpgradeState{Kind: "rollback", From: "26.12.0", To: "26.11.0", MigrateStarted: true, AnalyticsStarted: true}, "26.11.0", true},
		"the cut release is used": {&hostops.UpgradeState{Kind: "upgrade", From: "26.11.0", To: "26.12.0", MigrateStarted: true, AnalyticsStarted: true}, "26.12.0", false},
		// The run stopped before the ClickHouse half, so no view was dropped (J46-host3-1).
		"cut before ClickHouse": {&hostops.UpgradeState{Kind: "upgrade", From: "26.11.0", To: "26.12.0", MigrateStarted: true}, "26.11.0", false},
		// The rollback's retry ran to its end, so nothing is missing (J46-host2-1). Mutation: CutMigration not reading the flag.
		"a cut upgrade, finished": {&hostops.UpgradeState{Kind: "upgrade", From: "26.11.0", To: "26.12.0", MigrateStarted: true, AnalyticsStarted: true, AnalyticsFinished: true}, "26.11.0", false},
		"a rollback, finished":    {&hostops.UpgradeState{Kind: "rollback", From: "26.12.0", To: "26.11.0", MigrateStarted: true, AnalyticsStarted: true, AnalyticsFinished: true}, "26.11.0", false},
		"a migrate that ended":    {&hostops.UpgradeState{Kind: "upgrade", From: "26.11.0", To: "26.12.0", MigrateStarted: true, AnalyticsStarted: true, Migrated: true}, "26.11.0", false},
		"no run":                  {nil, "26.11.0", false},
	} {
		t.Run(name, func(t *testing.T) {
			store := hostops.UpgradeStateStore{Dir: t.TempDir()}
			if c.st != nil {
				if err := store.Write(c.st); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			tellCutAnalytics(Env{Stdout: &out}, store, c.cur)
			if told := strings.Contains(out.String(), "statistics views may be missing"); told != c.told {
				t.Errorf("told %v, want %v: %q", told, c.told, out.String())
			}
			if c.told && !strings.Contains(out.String(), "upgrade to 26.12.0 ") {
				t.Errorf("the line does not name the release that was cut: %q", out.String())
			}
		})
	}
}

// TestTheSummaryOfAnAnchoredRunNamesNoCommandThatCannotReplaceTheKey (C1R-R2-5): `rotate backup-sign` introduces a key by a line the old key signs and a plain
// `backup init` refuses a repository with a chain, so neither shuts a thief out. The summary names the one command that does, `backup init --new` with the
// owner's verify key, and says that the rotation does not.
func TestTheSummaryOfAnAnchoredRunNamesNoCommandThatCannotReplaceTheKey(t *testing.T) {
	var out bytes.Buffer
	printRestoreSummary(Env{Stdout: &out}, restore.State{Last: "2:" + strings.Repeat("a", 64)})
	s := out.String()
	if !strings.Contains(s, "`rotate backup-sign` does not shut it out") || !strings.Contains(s, "`ctrlz backup init --new --verify-key FILE`") ||
		strings.Contains(s, "`ctrlz backup init`") || strings.Contains(s, "is not built") {
		t.Fatalf("summary: %s", s)
	}
}

// TestTheMoveAsideRemedyOfAnAnchoredRunSeedsTheServerRepositoryBeforeTheDrain (C1R-R2-3, C1R-SEC-r2-1): the refusal of an in-place `--last` run over lines after the
// anchor tells the operator to move the repository aside and give it as --repo. That flow, through restoreFull: the server repository is empty and does not exist,
// no --secrets, and when step 3 drains the WAL it must already hold the verified chain cut at the anchor, and not the line after it. Mutation: seeding only in the
// secrets step leaves the directory missing at the drain, and the real drain then fails with every service stopped.
func TestTheMoveAsideRemedyOfAnAnchoredRunSeedsTheServerRepositoryBeforeTheDrain(t *testing.T) {
	e, _ := restoreEnv(t)
	off := t.TempDir()
	oc := newR7Chain(t, filepath.Join(off, "moved-repo"))
	oc.head() // line 3, after the anchor: what made the in-place run refuse
	host := &r7Host{data: t.TempDir()}
	var atDrain []byte
	host.onDrain = func() {
		files, err := catalog.ReadFiles(e.Backup.Paths.Repo)
		if err != nil {
			t.Errorf("no catalog in the server repository at the drain: %v", err)
			return
		}
		atDrain = bytes.Join(files, nil)
	}
	base := []string{"--last", oc.anchor, "--repo", oc.repo, "--verify-key", oc.vk, "--last-worked", r7Typed(oc)}
	ask := r7Full(t, e, host, base...)
	if ask.code != ExitUsage {
		t.Fatalf("the plan was not asked to be confirmed: %+v", ask)
	}
	run := r7Full(t, e, host, append(base, "--confirm", r7Confirm(t, ask))...)
	if run.code != ExitFailed || host.drains != 1 {
		t.Fatalf("exit %d, %d drains: %q", run.code, host.drains, run.err)
	}
	if n := bytes.Count(atDrain, []byte("\n")); n != 2 {
		t.Fatalf("the server repository held %d lines at the drain, want the 2 up to the anchor", n)
	}
	if bytes.Contains(atDrain, []byte(`"kind":"head"`)) {
		t.Fatal("the line after the anchor was copied to the server")
	}
}
