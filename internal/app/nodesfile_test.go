package app_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// A dev or test run without the host directory has no loop; production always has one, so a missing mount is an alert.
// Mutation: gating production on the directory too makes a production panel with no mount say nothing.
func TestNodesFileLoopIsBuiltWhereThereIsAFirewall(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	missing := filepath.Join(t.TempDir(), "absent")
	if app.NodesFileForTest(app.EnvTest, missing, nil, log, time.Now) != nil || app.NodesFileForTest(app.EnvDev, missing, nil, log, time.Now) != nil {
		t.Error("a run outside production with no directory has a node file loop")
	}
	if app.NodesFileForTest(app.EnvProduction, missing, nil, log, time.Now) == nil {
		t.Error("production has no node file loop without the directory")
	}
	if app.NodesFileForTest(app.EnvTest, t.TempDir(), nil, log, time.Now) == nil {
		t.Error("a test run with the directory has no loop")
	}
}

// The loop judges the age of its file by the wall clock, as the reader judges written_at. appclock.Now is time.Now, whose
// monotonic reading hides every step of the clock from Sub: after a step (chrony at boot) the reader would hold the file
// stale until the loop's own count of 50 s ran out. The test of the rows below cannot see this,
// because its clock starts from time.Now().UTC(), which carries no such reading.
//
// Mutation: keeping the time of a write as the clock gave it.
func TestNodesFileKeepsTheWallTimeOfItsWrite(t *testing.T) {
	put := app.NodesFilePutForTest(t.TempDir())
	now := time.Now()
	wrote, err := put("one", now)
	if err != nil {
		t.Fatal(err)
	}
	if wrote != wrote.Round(0) || !wrote.Equal(now) {
		t.Fatalf("kept %v for a write at %v, want its wall time alone", wrote, now)
	}
}

// applyRunner is the host's programs for ApplyFirewall: nft accepts and lists what the run checks.
type applyRunner struct{}

func (applyRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch {
	// The network is not up, as at boot: the run then judges no address of the host, which this test does not have.
	case name == "systemctl" && len(args) > 0 && args[0] == "is-active" && args[len(args)-1] == "network-online.target":
		return nil, errors.New("inactive")
	case name == "nft" && len(args) > 0 && args[0] == "list":
		return []byte("chain x { type filter hook input priority -5; policy drop; }"), nil
	case name == "systemctl" && len(args) > 0 && args[0] == "is-enabled":
		return []byte("masked\n"), nil
	case name == "ip":
		return []byte("[]"), nil
	}
	return nil, nil
}

func (r applyRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// nftSet is the elements of one set of the rendered table, sorted as the render sorts them.
func nftSet(t *testing.T, table, name string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(table, "set "+name+" {")
	if !ok {
		t.Fatalf("no set %s in the table", name)
	}
	body, _, _ := strings.Cut(rest, "\n\t}")
	_, el, ok := strings.Cut(body, "elements = { ")
	if !ok {
		return nil
	}
	el, _, _ = strings.Cut(el, " }")
	return strings.Split(el, ", ")
}

// openToAll is the rules of a table that accept TCP 9443 without naming a source set. There is none, whatever the rows. Only an
// accept is judged: the declarations of the sets src9443_4 and src9443_6 carry the number in their names and open nothing.
func openToAll(table string) []string {
	var out []string
	for _, l := range strings.Split(table, "\n") {
		if strings.Contains(l, "9443") && strings.Contains(l, " accept") && !strings.Contains(l, "@src9443_4 ") && !strings.Contains(l, "@src9443_6 ") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

// The check of the path test can fail: it passes the render as it is, with its empty and its filled source sets, and finds an
// accept of 9443 that names no set, also one that lists the port among others.
//
// Mutation it catches: reading the set declarations as rules, or reading no rule at all.
func TestOpenToAllFindsAnOpenRuleAndNoSetName(t *testing.T) {
	for name, in := range map[string]hostops.RenderInput{
		"empty": {}, "filled": {Sources9443: []netip.Addr{netip.MustParseAddr("185.12.64.200")}},
	} {
		table := hostops.Render(in)
		if got := openToAll(table); len(got) != 0 {
			t.Fatalf("%s: %q", name, got)
		}
		for _, rule := range []string{"tcp dport 9443 accept", "tcp dport { 80, 443, 9443 } accept"} {
			if got := openToAll(table + "\t\t" + rule + "\n"); !slices.Equal(got, []string{rule}) {
				t.Fatalf("%s: found %q, want %q", name, got, rule)
			}
		}
	}
}

type nodesRig struct {
	t    *testing.T
	ctx  context.Context
	d    *testpg.DB
	st   *store.Store
	dir  string
	now  time.Time
	step func(context.Context)
}

func (r *nodesRig) newLoop() {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.step = app.NodesFileForTest(app.EnvProduction, r.dir, r.st, log, func() time.Time { return r.now })
}

func (r *nodesRig) exec(sql string, args ...any) {
	r.t.Helper()
	if err := r.d.Exec(r.ctx, sql, args...); err != nil {
		r.t.Fatal(err)
	}
}

// file is the node file as the host's reader judges it.
func (r *nodesRig) file() (hostfw.Sets, time.Time) {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, hostfw.FileName))
	if err != nil {
		r.t.Fatal(err)
	}
	s, written, err := hostfw.Parse(b, false)
	if err != nil {
		r.t.Fatalf("the reader refuses what the worker wrote: %v", err)
	}
	return s, written
}

func addrs(in ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range in {
		out = append(out, netip.MustParseAddr(a))
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return strings.Compare(a.String(), b.String()) })
	return out
}

func (r *nodesRig) wantSets(what string, nodes, sources, probes, roles []netip.Addr) {
	r.t.Helper()
	s, _ := r.file()
	if !slices.Equal(s.Nodes, nodes) || !slices.Equal(s.Sources9443, sources) || !slices.Equal(s.Probes, probes) || !slices.Equal(s.RoleProbes, roles) {
		r.t.Fatalf("%s:\n nodes %v, want %v\n 9443 %v, want %v\n probes %v, want %v\n role %v, want %v",
			what, s.Nodes, nodes, s.Sources9443, sources, s.Probes, probes, s.RoleProbes, roles)
	}
}

// apply runs the host's `firewall apply` over the worker's directory and returns the table it wrote.
func (r *nodesRig) apply() string {
	r.t.Helper()
	d := r.t.TempDir()
	p := hostops.Paths{
		EtcDir: filepath.Join(d, "etc"), FirewallFile: filepath.Join(d, "etc", "firewall.nft"), HostFile: filepath.Join(d, "etc", "firewall.conf"),
		ComposeEnv: filepath.Join(d, "etc", "compose.env"), NftablesConf: filepath.Join(d, "nftables.conf"), FallbackFile: filepath.Join(d, "lib", "fallback.nft"),
		ChronyAllow: filepath.Join(d, "chrony", "ctrlz.conf"), HostFwDir: r.dir, SecretsDir: filepath.Join(d, "secrets"), StateDir: filepath.Join(d, "state"),
		LockPath: filepath.Join(d, "fw.lock"), HostLockPath: filepath.Join(d, "host.lock"), RestorePath: filepath.Join(d, "restore.json"), ResolvConf: filepath.Join(d, "resolv.conf"),
	}
	for _, dir := range []string{p.EtcDir, p.SecretsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
	if err := os.WriteFile(p.HostFile, []byte("uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.53\n"), 0o600); err != nil {
		r.t.Fatal(err)
	}
	code := hostops.ApplyFirewall(r.ctx, hostops.FirewallEnv{
		Paths: p, Run: applyRunner{}, Now: func() time.Time { return r.now },
		Interfaces: func() ([]string, error) { return []string{"lo", "eth0"}, nil },
		Acquire:    func(context.Context, string, string, time.Duration) (func(), error) { return func() {}, nil },
	})
	if code != hostops.FirewallOK {
		r.t.Fatalf("firewall apply exit %d", code)
	}
	b, err := os.ReadFile(p.FirewallFile)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

// alerts counts the open and the resolved host_firewall alerts of the loop, and gives the reason of the open one.
func (r *nodesRig) alerts() (open, resolved int, reason string) {
	r.t.Helper()
	if err := r.d.Scan(r.ctx, `SELECT count(*) FILTER (WHERE resolved_at IS NULL), count(*) FILTER (WHERE resolved_at IS NOT NULL),
		COALESCE(max(params ->> 'reason') FILTER (WHERE resolved_at IS NULL), '')
		FROM ctrlz.alerts WHERE kind = 'host_firewall' AND params ->> 'key' = 'nodes_file'`, nil, &open, &resolved, &reason); err != nil {
		r.t.Fatal(err)
	}
	return open, resolved, reason
}

func (r *nodesRig) enrolIssued(token, bound string) {
	r.t.Helper()
	r.exec(`INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip) VALUES (sha256(convert_to($1, 'UTF8')), now() + interval '15 minutes', NULLIF($2::text, '')::inet)`, token, bound)
}

// enrolled is an enrolment the host has sent its record for, from the address from.
func (r *nodesRig) enrolled(token, from string) {
	r.t.Helper()
	r.enrolIssued(token, from)
	r.exec(`UPDATE ctrlz.node_enrollments SET csr_der = '\x01', spki_sha256 = sha256(convert_to($1, 'UTF8')), key_fingerprint = encode(sha256(convert_to($1, 'UTF8')), 'hex'),
		hostname = 'node-host', os_release = 'Ubuntu 24.04', node_version = '1.0.0', dns_bind_ip = '10.0.0.5', dns_advertised_ip = '185.12.64.7',
		enrolled_from = $2::text::inet, enrolled_at = now(), state = 'pending_approval' WHERE token_hash = sha256(convert_to($1, 'UTF8'))`, token, from)
}

// TestNodesFileFromTheRowsToTheHostFirewall is the whole path of p6-ops 9.5 on a real Postgres as ctrlz_worker: the loop writes
// the file from node and enrolment rows, and `firewall apply` renders the table from that file. Before this writer the sets of
// every installed panel were empty, so no node could enrol.
//
// Mutations it catches: the loop not reading or not writing (no file); migration 0180's grants left out (the read fails);
// panel_source_ip or the proxy addresses left out of the store read; an issued enrolment not reaching the table; 9443 opened to
// every address for any row; a refused source put into a set; a revoked node or an expired or rejected token still in a set; no rewrite for written_at or after a clock step back; a removed file left
// until the minute; a write failure, too many addresses or a proxy address as a source with no alert, a second alert, or the
// alert never ended, or one that keeps its first reason when a write fails under it; a revocation held back while too many enrolments stand.
func TestNodesFileFromTheRowsToTheHostFirewall(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d := c.NewDB(ctx, t)
	r := &nodesRig{t: t, ctx: ctx, d: d, st: d.Store(ctx, t, store.RoleWorker), dir: t.TempDir(), now: time.Now().UTC()}
	r.newLoop()

	r.step(ctx)
	r.wantSets("an empty panel", nil, nil, nil, nil)
	if table := r.apply(); nftSet(t, table, "src9443_4") != nil || len(openToAll(table)) != 0 {
		t.Fatal("an empty panel opens 9443")
	}

	// An issued token bound to an address opens 9443 to it, and nothing else.
	r.enrolIssued("bound", "185.12.64.200")
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	r.wantSets("a bound token", nil, addrs("185.12.64.200"), nil, nil)
	table := r.apply()
	if got := nftSet(t, table, "src9443_4"); !slices.Equal(got, []string{"185.12.64.200"}) {
		t.Fatalf("9443 sources %v", got)
	}
	if got := nftSet(t, table, "nodes_4"); got != nil {
		t.Fatalf("a token put %v in the nodes set", got)
	}
	// The sets follow the one address of an enrolment and nothing else (owner decision 9). The hub refuses the token from a
	// second address and keeps that address on the row, and the second address is in no set.
	hubStore, admin := d.Store(ctx, t, store.RoleHub), d.Store(ctx, t, store.RoleAdmin)
	token := sha256.Sum256([]byte("bound"))
	if _, _, err := hubStore.HubEnroll(ctx, store.HubEnrollIn{TokenHash: token[:], From: netip.MustParseAddr("185.12.64.201")}); !errors.Is(err, store.ErrEnrollRefused) {
		t.Fatalf("Enroll from a second address: %v", err)
	}
	sourcesAre := func(what string, want ...string) {
		t.Helper()
		r.now = r.now.Add(10 * time.Second)
		r.step(ctx)
		r.wantSets(what, nil, addrs(want...), nil, nil)
		table := r.apply()
		if got := nftSet(t, table, "src9443_4"); !slices.Equal(got, want) {
			t.Fatalf("%s: 9443 sources %v, want %v", what, got, want)
		}
		if open := openToAll(table); len(open) != 0 {
			t.Fatalf("%s: 9443 is open to every address: %v", what, open)
		}
	}
	sourcesAre("a refused second address", "185.12.64.200")
	// The admin names the other address: the first leaves, the second enters.
	var id uuid.UUID
	if err := d.Scan(ctx, `SELECT id FROM ctrlz.node_enrollments WHERE token_hash = $1`, []any{token[:]}, &id); err != nil {
		t.Fatal(err)
	}
	if err := admin.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		ok, err := g.NodeEnrollmentSource(id, netip.MustParseAddr("185.12.64.201"))
		if err == nil && !ok {
			err = errors.New("the record did not take the address")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sourcesAre("the address changed", "185.12.64.201")
	// Revoked: the address leaves. Expired: it leaves before the worker has moved the row.
	r.exec(`UPDATE ctrlz.node_enrollments SET state = 'rejected', rejected_at = now() WHERE id = $1`, id)
	sourcesAre("a rejected enrolment")
	r.enrolIssued("old", "185.12.64.202")
	sourcesAre("a second token", "185.12.64.202")
	r.exec(`UPDATE ctrlz.node_enrollments SET expires_at = now() - interval '1 minute' WHERE token_hash = sha256(convert_to('old', 'UTF8'))`)
	sourcesAre("an expired enrolment")
	// A row of the release before, issued with no address, opens nothing.
	r.exec(`DELETE FROM ctrlz.node_enrollments`)
	r.enrolIssued("unbound", "")
	sourcesAre("an enrolment with no address")
	// A worker that stopped writing leaves a stale file; the next step renews it.
	r.now = r.now.Add(4 * time.Minute)
	_, stale := r.file()
	r.step(ctx)
	if _, written := r.file(); !written.After(stale) {
		t.Fatal("the loop did not renew a stale file")
	}

	// A node, with a private bind address behind NAT and a private path to the panel; one host waits for approval and one approved
	// host has no certificate yet.
	r.exec(`DELETE FROM ctrlz.node_enrollments`)
	var node string
	if err := d.Scan(ctx, `INSERT INTO ctrlz.nodes (slot, name, status, dns_bind_ip, dns_advertised_ip, proxy_bind_ip, proxy_advertised_ip, free_bind_ip, free_advertised_ip, panel_source_ip)
		VALUES (1, 'one', 'active', '10.1.0.5', '185.12.64.7', '10.1.0.6', '185.12.64.8', '10.1.0.9', '185.12.64.9', '10.20.0.7') RETURNING id::text`, nil, &node); err != nil {
		t.Fatal(err)
	}
	r.enrolled("waiting", "10.20.0.8")
	r.enrolled("approved", "10.20.0.9")
	r.exec(`UPDATE ctrlz.node_enrollments SET state = 'approved', node_id = $1 WHERE token_hash = sha256(convert_to('approved', 'UTF8'))`, node)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	nodes := addrs("10.20.0.7", "185.12.64.7")
	r.wantSets("a node and two enrolments", nodes, addrs("10.20.0.7", "10.20.0.8", "10.20.0.9", "185.12.64.7"), addrs("185.12.64.7"), addrs("185.12.64.9"))
	table = r.apply()
	if got := nftSet(t, table, "nodes_4"); !slices.Equal(got, []string{"10.20.0.7", "185.12.64.7"}) {
		t.Fatalf("nodes set %v", got)
	}
	// Once Poll has issued the certificate the enrolment opens nothing of its own.
	r.exec(`UPDATE ctrlz.node_enrollments SET cert_der = '\x3001' WHERE token_hash = sha256(convert_to('approved', 'UTF8'))`)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	r.wantSets("a certificate issued", nodes, addrs("10.20.0.7", "10.20.0.8", "185.12.64.7"), addrs("185.12.64.7"), addrs("185.12.64.9"))

	// A revoked node leaves every set.
	r.exec(`DELETE FROM ctrlz.node_enrollments`)
	r.exec(`UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, node)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	r.wantSets("a revoked node", nil, nil, nil, nil)
	table = r.apply()
	for _, gone := range []string{"10.20.0.7", "185.12.64.7", "185.12.64.9"} {
		if strings.Contains(table, gone) {
			t.Fatalf("%s of the revoked node is still in the table", gone)
		}
	}

	// An unchanged file is written again within the minute, so written_at never goes stale, and after a clock step backwards.
	_, first := r.file()
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	if _, w := r.file(); !w.Equal(first) {
		t.Fatalf("an unchanged file was written again after 10 s")
	}
	r.now = first.Add(time.Minute)
	r.step(ctx)
	if _, w := r.file(); !w.Equal(r.now) {
		t.Fatalf("written_at %v a minute later, want %v", w, r.now)
	}
	r.now = r.now.Add(-time.Hour)
	r.step(ctx)
	if _, w := r.file(); !w.Equal(r.now) {
		t.Fatalf("written_at %v after the clock stepped back, want %v", w, r.now)
	}
	// A file that is gone is put back at the next step.
	if err := os.Remove(filepath.Join(r.dir, hostfw.FileName)); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	r.wantSets("after the file was removed", nil, nil, nil, nil)

	// A write that fails: one alert, however many steps, ended by the first write that works, also by a new process.
	path := filepath.Join(r.dir, hostfw.FileName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		r.now = r.now.Add(10 * time.Second)
		r.step(ctx)
	}
	if open, resolved, reason := r.alerts(); open != 1 || resolved != 0 || reason != "nodes_file_write" {
		t.Fatalf("a failing write: %d open, %d resolved, reason %q", open, resolved, reason)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.newLoop()
	r.step(ctx)
	if open, resolved, _ := r.alerts(); open != 0 || resolved != 1 {
		t.Fatalf("after a good write: %d open, %d resolved", open, resolved)
	}

	// Too many 9443 sources, which a stolen admin session makes with bound tokens: the enrolment sources are left out and the
	// node sets stay current, so a revocation still reaches the firewall.
	var second string
	if err := d.Scan(ctx, `INSERT INTO ctrlz.nodes (slot, name, status, dns_bind_ip, dns_advertised_ip, panel_source_ip)
		VALUES (2, 'two', 'active', '10.1.0.20', '185.12.64.20', '10.20.0.20') RETURNING id::text`, nil, &second); err != nil {
		t.Fatal(err)
	}
	r.exec(`INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip)
		SELECT sha256(convert_to('many-' || i::text, 'UTF8')), now() + interval '15 minutes', ('185.12.65.' || i::text)::inet FROM generate_series(1, 65) AS i`)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	two := addrs("10.20.0.20", "185.12.64.20")
	r.wantSets("too many sources", two, two, addrs("185.12.64.20"), nil)
	if open, _, reason := r.alerts(); open != 1 || reason != "nodes_file_too_many" {
		t.Fatalf("too many sources: %d open, reason %q", open, reason)
	}
	r.exec(`UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1`, second)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	r.wantSets("revoked while too many sources stand", nil, nil, nil, nil)
	if open, _, _ := r.alerts(); open != 1 {
		t.Fatalf("%d alerts open while the sources are still too many", open)
	}
	r.exec(`DELETE FROM ctrlz.node_enrollments`)
	r.step(ctx)
	if open, _, _ := r.alerts(); open != 0 {
		t.Fatalf("%d alerts open after the sets fit again", open)
	}

	// A proxy address set after the confirmation: the panel source it equals is in no set, and the alert says why the node is
	// shut out. The proxy address is another node's row, so only the store read can bring it. A revoked node stays revoked, so
	// these are two more nodes.
	r.exec(`INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip, panel_source_ip) VALUES (3, 'three', 'active', '185.12.64.30', '10.20.0.30')`)
	r.exec(`INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip, proxy_bind_ip) VALUES (4, 'four', 'active', '185.12.64.40', '10.20.0.30')`)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	both := addrs("185.12.64.30", "185.12.64.40")
	r.wantSets("a proxy address as a panel source", both, both, both, nil)
	if strings.Contains(r.apply(), "10.20.0.30") {
		t.Fatal("a proxy address is in the table")
	}
	if open, _, reason := r.alerts(); open != 1 || reason != "nodes_file_proxy_source" {
		t.Fatalf("a proxy address as a source: %d open, reason %q", open, reason)
	}
	// A write that fails while that alert stands takes its place, and gives it back once the file is written again.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	if open, _, reason := r.alerts(); open != 1 || reason != "nodes_file_write" {
		t.Fatalf("a failing write under a left-out source: %d open, reason %q", open, reason)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	if open, _, reason := r.alerts(); open != 1 || reason != "nodes_file_proxy_source" {
		t.Fatalf("written again with the source still left out: %d open, reason %q", open, reason)
	}
	r.exec(`UPDATE ctrlz.nodes SET proxy_bind_ip = NULL, proxy_advertised_ip = '185.12.64.41' WHERE slot = 4`)
	r.now = r.now.Add(10 * time.Second)
	r.step(ctx)
	with := addrs("10.20.0.30", "185.12.64.30", "185.12.64.40")
	r.wantSets("the proxy address moved away", with, with, both, nil)
	if open, _, _ := r.alerts(); open != 0 {
		t.Fatalf("%d alerts open after the source is let in again", open)
	}

	// Rows that cannot be read: nothing for a short loss, an alert after a minute of it, and the file stays.
	r.exec(`REVOKE SELECT ON ctrlz.nodes FROM ctrlz_worker`)
	for range 5 {
		r.step(ctx)
	}
	if open, _, _ := r.alerts(); open != 0 {
		t.Fatal("five failed reads raised an alert")
	}
	r.step(ctx)
	if open, _, reason := r.alerts(); open != 1 || reason != "nodes_file_read" {
		t.Fatalf("a minute of failed reads: %d open, reason %q", open, reason)
	}
	r.exec(`GRANT SELECT ON ctrlz.nodes TO ctrlz_worker`)
	r.step(ctx)
	if open, _, _ := r.alerts(); open != 0 {
		t.Fatal("the alert stays after a good read")
	}
}
