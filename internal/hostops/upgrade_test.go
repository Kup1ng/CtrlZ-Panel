package hostops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// upKit is a panel host in a scratch tree with release 26.11.0 in use and a file of release 26.12.0, and a fake for everything outside the
// process: the scripts, Compose, the admin container, the backup, the clock. One log holds every outside call in order, so a test asserts
// the order of the design (backups, nodes, host, stack, health) and not only that each call happened.
type upKit struct {
	t       *testing.T
	tk      *treeKit
	env     UpgradeEnv
	archive string
	log     []string
	out     *bytes.Buffer
	fleet   *upFleet
	rec     *fakeRec
	st      UpgradeStateStore
	state   string

	cancelAt      int // a call number at which the context is cancelled (Ctrl-C), and the cancel to call
	cancel        context.CancelFunc
	killAt, ticks int                    // a call number at which the process "dies": the fake panics with errKilled
	killIf        func(what string) bool // a call at which the process dies every time it is made
	failScript    map[string]error
	readyFails    func(current string) bool
	minCode       int64
	backupErr     error
	notReady      bool
	free          int64
	healthByLink  bool
	bundleRows    string // the answer of `admin bundles --json`; empty is a node bundle at 7 and filters at 3, both active
	psqlErr       error
	afterScript   func(verb, release string) // runs after a script verb of the kit, with its release name
	alerts        []fakeAlert                // the critical alerts of the database, with the time each was opened
	imageHeld     string                     // the id a tag is held with when `image-id` is asked; empty is no image
	backupFail    map[opsrec.Kind]error      // a backup run that fails after the preflight passed (backupErr fails the preflight too)
	hung          bool                       // a one-off migration of an earlier try never ends: only `settle` with `cut` gets past it
}

// fakeAlert is a row of ctrlz.alerts as the end test reads it.
type fakeAlert struct {
	kind    string
	opened  time.Time
	resolve bool
}

var alertBoundRE = regexp.MustCompile(`created_at >= '([^']+)'`)

// alertRows answers the statement of step 6 as the database does: the open critical alerts opened at or after the bound in the statement,
// grouped by kind. The bound is read from the statement itself, so a statement that asks from another time gets other rows.
func (k *upKit) alertRows(q string) string {
	m := alertBoundRE.FindStringSubmatch(q)
	if m == nil {
		return ""
	}
	bound, err := time.Parse(opsrec.TimeLayout, m[1])
	if err != nil {
		k.t.Fatalf("the bound %q is not a time", m[1])
	}
	n := map[string]int{}
	for _, a := range k.alerts {
		if !a.resolve && !a.opened.Before(bound) {
			n[a.kind]++
		}
	}
	var kinds []string
	for kind := range n {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	var b strings.Builder
	for _, kind := range kinds {
		fmt.Fprintf(&b, "%s|%d\n", kind, n[kind])
	}
	return b.String()
}

var errKilled = errors.New("killed")

// errHung is the fake's `settle` waiting for a migration that never ends.
var errHung = errors.New("hung")

func upFiles(tk *treeKit, ver, minFrom string, code int64, bootstrap bool) map[string]string {
	return upFilesNV(tk, ver, minFrom, code, bootstrap, 7)
}

// upFilesNV is upFiles for a release whose node bundle has version nv.
func upFilesNV(tk *treeKit, ver, minFrom string, code int64, bootstrap bool, nv uint64) map[string]string {
	f := tk.files(ver)
	// The release carries the node bundle of its own node_version, as the builder makes it.
	delete(f, "bundles/node-5.ctrlz")
	f[fmt.Sprintf("bundles/node-%d.ctrlz", nv)] = "n"
	b, _ := json.Marshal(release.ReleaseInfo{Release: ver, MinFrom: minFrom, Code: code, NodeVersion: nv, Secrets: []string{}, KeyDomains: []string{}, Bootstrap: bootstrap, MinFreeGiB: 2})
	f["release.json"] = string(b)
	return f
}

// upFleet is the simulated fleet with every raise logged.
type upFleet struct {
	*simFleet
	kit *upKit
}

func (f upFleet) SetTarget(ctx context.Context, id string, v uint64) (string, error) {
	f.kit.tick("raise " + id)
	return f.simFleet.SetTarget(ctx, id, v)
}

func newUpKit(t *testing.T) *upKit { return newUpKitMin(t, 1) }

// newUpKitMin is newUpKit whose new release forbids going below minVersion (the CheckRollbackTarget side of the way back).
func newUpKitMin(t *testing.T, minVersion uint64) *upKit { return newUpKitNV(t, minVersion, 7) }

// newUpKitNV is newUpKitMin whose release in use (26.11.0) carries a node bundle of version curNV; the new release carries 7.
func newUpKitNV(t *testing.T, minVersion, curNV uint64) *upKit {
	t.Helper()
	tk := newTreeKit(t)
	k := &upKit{t: t, tk: tk, out: &bytes.Buffer{}, rec: &fakeRec{}, minCode: 170, free: 100, state: filepath.Join(t.TempDir(), "ops")}
	k.st = UpgradeStateStore{Dir: k.state}
	cur := tk.k.releaseArchiveAt(t, upFilesNV(tk, "26.11.0", "26.0.0", 170, false, curNV), installNow.Add(-3*time.Hour), 1)
	kr, err := tk.tree.Stage(cur, tk.root, tk.now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.11.0"; v.Node = 6 }); err != nil {
		t.Fatal(err)
	}
	_ = kr
	k.archive = tk.k.releaseArchiveAt(t, upFiles(tk, "26.12.0", "26.11.0", 178, true), installNow.Add(-2*time.Hour), minVersion)
	fl := newFleet()
	fl.add(1, "primary", 6)
	fl.add(2, "", 6)
	fl.add(3, "fallback", 6)
	k.fleet = &upFleet{simFleet: fl, kit: k}
	k.env = UpgradeEnv{
		Tree: tk.tree, Root: tk.root, State: k.st, Paths: HostPaths{StateDir: filepath.Join(t.TempDir(), "host")}, Srv: tk.tree.Opt, SecretsDir: t.TempDir(),
		Now: func() time.Time { return installNow }, Out: k.out, Compose: &upCompose{k: k}, Script: &upScript{k: k}, Admin: k.fleet, Clock: fl.clock(),
		Rec: &upRec{k: k}, Backup: func(_ context.Context, kind opsrec.Kind) error {
			k.tick("backup " + string(kind))
			if err := k.backupFail[kind]; err != nil {
				return err
			}
			return k.backupErr
		},
		BackupReady: func(context.Context) error { return k.backupErr }, FreeGiB: func(string) (int64, error) { return k.free, nil },
		ApplyHost: func(context.Context, ApplyHostInput) error { k.tick("applyhost@" + k.link()); return nil },
		Run:       &upRun{k: k},
		// One boot for every kit, the one withUnitKit starts with. Nil asks the kernel: Linux answers with an id and Windows with none, so
		// a run opened here and then taken up by a unit kit read as taken up after a restart on Linux alone.
		BootID: func() string { return "boot-1" },
		PSQL: func(_ context.Context, q string) (string, error) {
			if k.psqlErr != nil {
				return "", k.psqlErr
			}
			if strings.Contains(q, "ctrlz.alerts") {
				return k.alertRows(q), nil
			}
			if strings.Contains(q, "version_id") {
				return fmt.Sprintf("%d|%d\n", k.minCode, 178), nil
			}
			return fmt.Sprintf("%d\n", k.minCode), nil
		},
	}
	// The import waits as the real one does (ten minutes, five seconds); a clock that moves with every wait ends a wait for a row that never comes.
	bundleNow := installNow
	k.env.Bundles = BundleStep{Compose: &upCompose{k: k}, Now: func() time.Time { return bundleNow }, Sleep: func(d time.Duration) { bundleNow = bundleNow.Add(d) }, Say: k.env.say,
		Import: func(context.Context, string) error { k.tick("import"); return nil }}
	k.env.Health = HealthEnv{
		Hosts: func() (string, string, error) { return "p.example", "a.example", nil },
		GET:   func(context.Context, string) (int, error) { return 200, nil }, LeaseLive: func(context.Context) (bool, error) { return true, nil },
		HubPin: func(context.Context) ([]byte, error) { return []byte("p"), nil }, HubSPKI: func(context.Context) ([]byte, error) { return []byte("p"), nil },
		Now: func() time.Time { return fl.now }, Sleep: func(d time.Duration) { fl.now = fl.now.Add(d) }, Within: 20 * time.Second, Every: 5 * time.Second,
	}
	return k
}

func (k *upKit) link() string { n, _ := k.tk.tree.Current(); return n }

// tick logs one outside call and dies at the chosen one.
func (k *upKit) tick(what string) {
	k.ticks++
	k.log = append(k.log, what)
	if k.cancelAt != 0 && k.ticks == k.cancelAt && k.cancel != nil {
		k.cancel()
	}
	if k.killAt != 0 && k.ticks == k.killAt || k.killIf != nil && k.killIf(what) {
		panic(errKilled)
	}
}

// upRun is the Runner of the kit. The one program the upgrade starts through it is `sh <release>/scripts/host-compose.sh gen-secrets V`; the
// log says which release's script ran and where the link was, which is what C3-R2-1 is about.
type upRun struct{ k *upKit }

func (r *upRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "sh" && len(args) == 3 && filepath.Base(args[0]) == "host-compose.sh" && args[1] == "gen-secrets" {
		rel := filepath.Base(filepath.Dir(filepath.Dir(args[0])))
		r.k.tick(fmt.Sprintf("gen-secrets %s@%s", rel, r.k.link()))
		return nil, r.k.failScript["gen-secrets"]
	}
	return nil, fmt.Errorf("unexpected program %s", name)
}

func (r *upRun) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

type upScript struct{ k *upKit }

func (s *upScript) Do(_ context.Context, verb, dir string, args ...string) error {
	what := fmt.Sprintf("script %s %s@%s", verb, filepath.Base(dir), s.k.link())
	if verb == "settle" && len(args) > 0 {
		what += " " + strings.Join(args, " ")
	}
	s.k.tick(what)
	if verb == "settle" && s.k.hung {
		if !slices.Equal(args, []string{"cut"}) {
			panic(errHung)
		}
		s.k.hung = false
	}
	if s.k.afterScript != nil {
		defer s.k.afterScript(verb, filepath.Base(dir))
	}
	if err := s.k.failScript[verb+"@"+filepath.Base(dir)]; err != nil {
		return err
	}
	if verb == "ready" && s.k.readyFails != nil && s.k.readyFails(s.k.link()) {
		return errors.New("not ready")
	}
	return nil
}

type upCompose struct{ k *upKit }

func (c *upCompose) Do(_ context.Context, verb string, args ...string) ([]byte, error) {
	if verb == "admin" && len(args) > 0 && args[0] == "bundles" {
		if c.k.bundleRows != "" {
			return []byte(c.k.bundleRows), nil
		}
		return []byte(`[{"kind":"node","version":7,"state":"active"},{"kind":"filters","version":3,"state":"active"}]`), nil
	}
	if verb == "health" {
		return []byte(goodHealth), nil
	}
	if verb == "image-id" {
		if c.k.imageHeld != "" {
			return []byte("sha256:" + c.k.imageHeld + "\n"), nil
		}
		return nil, nil
	}
	c.k.tick("compose " + verb)
	return nil, nil
}

type upRec struct{ k *upKit }

func (r *upRec) Record(ctx context.Context, rec opsrec.Record) error { return r.k.rec.Record(ctx, rec) }
func (r *upRec) NoteErr(ctx context.Context, e string, f map[string]string) error {
	r.k.tick("note " + e)
	return r.k.rec.NoteErr(ctx, e, f)
}

func (k *upKit) upgrade(cfg UpgradeConfig) int {
	k.t.Helper()
	if cfg.Archive == "" {
		cfg.Archive = k.archive
	}
	return Upgrade(context.Background(), cfg, k.env)
}

func (k *upKit) index(prefix string) int {
	for i, l := range k.log {
		if strings.HasPrefix(l, prefix) {
			return i
		}
	}
	return -1
}

func (k *upKit) versions() trust.Versions {
	v, _ := trust.ReadVersions(k.tk.tree.Trust)
	return v
}

func (k *upKit) lastRun() opsrec.Run {
	k.t.Helper()
	if len(k.rec.runs) == 0 {
		k.t.Fatal("no run was recorded")
	}
	return k.rec.runs[len(k.rec.runs)-1]
}

func (k *upKit) state0() *UpgradeState {
	st, err := k.st.Read()
	if err != nil {
		k.t.Fatal(err)
	}
	return st
}

// The whole run of the design (10.9 item 4): backups, then the nodes, then the host, the stack, the end test, the notes. The order is the
// claim: a node raised after the panel, or a link moved before the backups, breaks the way back.
// Mutation: moving stepNodes after stepHost, dropping a backup kind, or switching the link before the images each fails an order check.
func TestUpgradeRunsTheStepsInOrder(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	iBackup, iRaise, iApply, iStop, iMigrate, iReady, iNote := k.index("backup base"), k.index("raise"), k.index("applyhost"), k.index("script stop-apps"), k.index("script migrate"), k.index("script ready"), k.index("note release.upgraded")
	if !(iBackup >= 0 && iBackup < iRaise && iRaise < iApply && iApply < iStop && iStop < iMigrate && iMigrate < iReady && iReady < iNote) {
		t.Fatalf("the order of the run is wrong:\n%s", strings.Join(k.log, "\n"))
	}
	for _, want := range []string{"backup base", "backup clickhouse", "backup secrets", "raise node-c", "raise node-b", "raise node-a", "gen-secrets 26.12.0@26.11.0",
		"script data 26.12.0@26.12.0", "script bootstrap-repair 26.12.0@26.12.0", "script apps 26.12.0@26.12.0"} {
		if k.index(want) < 0 {
			t.Errorf("%q is missing from\n%s", want, strings.Join(k.log, "\n"))
		}
	}
	// The apply of the host runs before the link moves; every script verb runs with it moved.
	if !strings.HasSuffix(k.log[iApply], "@26.11.0") || !strings.HasSuffix(k.log[iStop], "@26.12.0") {
		t.Errorf("the link moved at the wrong time: %q, %q", k.log[iApply], k.log[iStop])
	}
	if v := k.versions(); v.Panel != "26.12.0" || v.Node != 7 {
		t.Errorf("versions.json = %+v", v)
	}
	st := k.state0()
	if !st.Ended || st.State != "ok" || !st.NoteWritten(EventReleaseUpgraded) || st.SwitchedAt == "" {
		t.Errorf("the state is %+v", st)
	}
	r := k.lastRun()
	if r.Kind != opsrec.KindUpgrade || r.State != opsrec.StateOK || r.Detail["class"] != "panel" || r.Detail["from"] != "26.11.0" || r.Detail["to"] != "26.12.0" ||
		fmt.Sprint(r.Detail["step_health"]) != "ok" || fmt.Sprint(r.Detail["min_code"]) != "170" || fmt.Sprint(r.Detail["schema"]) != "178" || r.Detail["rollback"] != "open" || r.Detail["rollback_to"] != "26.11.0" {
		t.Errorf("the last record is %+v", r.Detail)
	}
	if k.fleet.raises[0] != "node-c" || k.fleet.raises[2] != "node-a" {
		t.Errorf("the order of nodes %v", k.fleet.raises)
	}
}

// A run killed at any outside call and started again with the same file ends well, raises each node once, makes each backup once and writes
// the note once: upgrade.json is what makes a rerun a continuation (10.9 item 4, test 5 of 10.7).
// Mutation: not writing the state before a step, or writing the notes before the end test, fails some kill point.
func TestUpgradeKilledAtEachCallAndRunAgain(t *testing.T) {
	probe := newUpKit(t)
	if code := probe.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatal(code)
	}
	total := probe.ticks
	if total < 15 {
		t.Fatalf("only %d outside calls in a run", total)
	}
	for kill := 1; kill <= total; kill++ {
		k := newUpKit(t)
		k.killAt = kill
		func() {
			defer func() {
				if r := recover(); r != nil && r != errKilled {
					panic(r)
				}
			}()
			k.upgrade(UpgradeConfig{})
		}()
		k.killAt = 0
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("kill at call %d (%s): the rerun ended with %d\n%s", kill, k.log[kill-1], code, k.out)
		}
		if k.link() != "26.12.0" || k.versions().Panel != "26.12.0" {
			t.Errorf("kill at %d: the host is not on 26.12.0", kill)
		}
		count := func(p string) int {
			n := 0
			for _, l := range k.log {
				if strings.HasPrefix(l, p) {
					n++
				}
			}
			return n
		}
		if n := len(k.fleet.raises); n < 3 || n > 4 {
			t.Errorf("kill at %d (%s): %d accepted raises, want 3 (4 when the kill came between the raise and its end)", kill, k.log[kill-1], n)
		}
		if count("note release.upgraded") > 2 || !k.state0().NoteWritten(EventReleaseUpgraded) {
			t.Errorf("kill at %d: notes %d", kill, count("note release.upgraded"))
		}
		if st := k.state0(); !st.Ended || st.State != "ok" {
			t.Errorf("kill at %d: state %+v", kill, st)
		}
	}
}

func TestUpgradeRefusesBeforeChangingAnything(t *testing.T) {
	type c struct {
		name string
		mut  func(*upKit) UpgradeConfig
		want string
	}
	for _, tc := range []c{
		{"a file that is not a bundle", func(k *upKit) UpgradeConfig {
			p := filepath.Join(t.TempDir(), "junk")
			_ = os.WriteFile(p, []byte("not a bundle"), 0o644)
			return UpgradeConfig{Archive: p}
		}, "refused"},
		{"a release at or below the one in use", func(k *upKit) UpgradeConfig {
			return UpgradeConfig{Archive: k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.11.0", "26.0.0", 170, false), installNow.Add(-time.Hour), 1)}
		}, "not_newer"},
		{"a min_from above the release in use", func(k *upKit) UpgradeConfig {
			return UpgradeConfig{Archive: k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.13.0", "26.12.0", 178, false), installNow.Add(-time.Hour), 1)}
		}, "min_from"},
		{"too little free space", func(k *upKit) UpgradeConfig { k.free = 1; return UpgradeConfig{} }, "no_space"},
		{"no backup", func(k *upKit) UpgradeConfig { k.backupErr = errors.New("no base"); return UpgradeConfig{} }, "no_backup"},
		{"a node that does not speak", func(k *upKit) UpgradeConfig {
			age := int64(500)
			k.fleet.nodes[1].HeartbeatAgeS = &age
			return UpgradeConfig{}
		}, "node_not_ready"},
		{"a missing kek_root", func(k *upKit) UpgradeConfig {
			k.env.Tree = k.tk.tree
			k.archive = k.tk.k.releaseArchiveAt(t, withKeyDomains(upFiles(k.tk, "26.12.0", "26.11.0", 178, false)), installNow.Add(-2*time.Hour), 1)
			return UpgradeConfig{}
		}, "no_kek"},
	} {
		k := newUpKit(t)
		cfg := tc.mut(k)
		code := k.upgrade(cfg)
		if code != UpgradeRefused || !strings.Contains(k.out.String(), tc.want) {
			t.Errorf("%s: exit %d, %q", tc.name, code, k.out)
		}
		if k.link() != "26.11.0" || k.index("applyhost") >= 0 || k.index("raise") >= 0 || len(k.rec.runs) != 0 || k.state0() != nil {
			t.Errorf("%s: something changed or was recorded (link %s, log %v)", tc.name, k.link(), k.log)
		}
	}
}

func withKeyDomains(f map[string]string) map[string]string {
	var ri release.ReleaseInfo
	_ = json.Unmarshal([]byte(f["release.json"]), &ri)
	ri.KeyDomains = []string{"totp"}
	b, _ := json.Marshal(ri)
	f["release.json"] = string(b)
	return f
}

func TestUpgradeStopsAtAFailingNodeAndLeavesThePanel(t *testing.T) {
	k := newUpKit(t)
	bad := k.fleet.nodes[1]
	bad.failsAfter, bad.neverRuns = 20*time.Second, true
	code := k.upgrade(UpgradeConfig{})
	if code != UpgradeStoppedAtNode {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.link() != "26.11.0" || k.index("applyhost") >= 0 || k.versions().Panel != "26.11.0" {
		t.Errorf("the panel changed: %s %v", k.link(), k.log)
	}
	r := k.lastRun()
	if r.State != opsrec.StateFailed || r.Detail["stopped_node"] != "node-b" || r.Detail["error"] != "node_failed" || fmt.Sprint(r.Detail["step_nodes"]) != "failed" {
		t.Errorf("the record is %+v", r.Detail)
	}
	if st := k.state0(); !st.Ended || st.State != "failed" {
		t.Errorf("state %+v", st)
	}
	// Mutation: raising the node after the failed one, or noting an upgrade that did not happen.
	if len(k.fleet.raises) != 2 || k.index("note") >= 0 {
		t.Errorf("raises %v, log %v", k.fleet.raises, k.log)
	}
	// The node is fixed and the same command runs again: it is a new run that finds the first node done and goes on.
	bad.neverRuns, bad.failsAfter = false, 0

	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("the second run: exit %d\n%s", code, k.out)
	}
	// The node kept the failure it reported (as the agent does until it sees the target cleared), so the run takes the target back and
	// waits for the node to report idle before it asks again; judging the old report would stop the run at once (C3-R1-4).
	// Mutation: dropping releaseFailedTarget from upgradeOne ends the second run with node_failed and exit 6.
	if len(k.fleet.clears) != 1 || k.fleet.clears[0] != "node-b" {
		t.Errorf("clears %v", k.fleet.clears)
	}
}

func TestUpgradeAnotherFileWhileARunIsOpenIsRefused(t *testing.T) {
	k := newUpKit(t)
	k.killAt = k.ticks + 4
	func() {
		defer func() { _ = recover() }()
		k.upgrade(UpgradeConfig{})
	}()
	k.killAt = 0
	other := k.tk.k.releaseArchiveAt(t, upFiles(k.tk, "26.13.0", "26.11.0", 179, false), installNow.Add(-time.Hour), 1)
	if code := k.upgrade(UpgradeConfig{Archive: other}); code != UpgradeRefused || !strings.Contains(k.out.String(), "has not ended") {
		t.Fatalf("exit %d, %q", code, k.out)
	}
}

func TestUpgradeNodesOnlyEndsAfterTheNodes(t *testing.T) {
	k := newUpKit(t)
	if code := k.upgrade(UpgradeConfig{NodesOnly: true}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	if k.link() != "26.11.0" || k.index("applyhost") >= 0 || k.index("backup") >= 0 {
		t.Errorf("the panel was touched: %v", k.log)
	}
	// The release is staged and the record says so; the full run later finds the nodes done.
	if _, err := k.tk.tree.Read("26.12.0"); err != nil {
		t.Errorf("the release is not staged: %v", err)
	}
	// Mutation: recording the new release as the manifest version of a nodes-only run makes the worker fold a release the panel is not on.
	cur, _ := k.tk.tree.Read("26.11.0")
	if r := k.lastRun(); r.Detail["nodes_only"] != true || r.State != opsrec.StateOK || fmt.Sprint(r.Detail["manifest_version"]) != fmt.Sprint(cur.Manifest.Version) {
		t.Errorf("record %+v", r.Detail)
	}
	raises := len(k.fleet.raises)
	if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
		t.Fatalf("the full run: exit %d\n%s", code, k.out)
	}
	if len(k.fleet.raises) != raises || k.link() != "26.12.0" {
		t.Errorf("raises %d -> %d, link %s", raises, len(k.fleet.raises), k.link())
	}
}

func TestUpgradeSkippedNodeIsNotRaisedOrAsked(t *testing.T) {
	k := newUpKit(t)
	age := int64(900)
	k.fleet.nodes[0].HeartbeatAgeS = &age // node-a is down
	tgt := int64(7)
	k.fleet.nodes[0].TargetVersion = &tgt
	if code := k.upgrade(UpgradeConfig{Skip: []string{"node-a"}, Yes: true}); code != UpgradeOK {
		t.Fatalf("exit %d\n%s", code, k.out)
	}
	for _, r := range k.fleet.raises {
		if r == "node-a" {
			t.Error("the skipped node was raised")
		}
	}
	if len(k.fleet.clears) != 1 || k.fleet.clears[0] != "node-a" {
		t.Errorf("clears %v", k.fleet.clears)
	}
}

func TestUpgradeNoNodeBundleStopsBeforeTheNodes(t *testing.T) {
	k := newUpKit(t)
	k.env.Bundles.Compose = noNodeRows{}
	code := k.upgrade(UpgradeConfig{})
	if code != UpgradeFailed || k.index("raise") >= 0 || k.link() != "26.11.0" || fmt.Sprint(k.lastRun().Detail["error"]) != "no_node_bundle" {
		t.Fatalf("exit %d, link %s, %v, %v", code, k.link(), k.log, k.lastRun().Detail)
	}
}

type noNodeRows struct{}

func (noNodeRows) Do(context.Context, string, ...string) ([]byte, error) {
	return []byte(`[{"kind":"filters","version":3,"state":"active"}]`), nil
}
