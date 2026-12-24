package tracetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// chLab is a real ClickHouse of the pinned image, started through the entrypoint wrapper of the Compose file with the real users.xml and
// ctrlz.xml and the real migrations applied. It is the lab of internal/hub/hubingest cut down to what this test needs (no stop, kill or
// restart), copied and not shared because both are test files and a third package must not import another's _test.go. It needs Docker and
// runs on GitHub only (D69).
type chLab struct {
	t    *testing.T
	addr string
	pw   map[string]string
}

func chUserList() []string {
	return []string{"migrator", "ingest", "api", "preview", "janitor", "backup"}
}

func repoRootOf(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	// internal/worker/analytics/tracetest/chlab_test.go
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
}

func startCHLab(t *testing.T) *chLab {
	t.Helper()
	if testing.Short() {
		t.Skip("-short: container tests skipped")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for this test (use -short to skip)")
	}
	root := repoRootOf(t)
	raw, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Entrypoint  []string          `yaml:"entrypoint"`
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("docker-compose.yml: %v", err)
	}
	svc := doc.Services["clickhouse"]
	if len(svc.Entrypoint) != 3 || svc.Entrypoint[0] != "/bin/sh" || svc.Entrypoint[1] != "-c" {
		t.Fatalf("the clickhouse entrypoint is not /bin/sh -c <script>: %q", svc.Entrypoint)
	}
	lab := &chLab{t: t, pw: map[string]string{}}
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	lab.addr = fmt.Sprintf("127.0.0.1:%d", port)
	name := fmt.Sprintf("ctrlz-ch-test-%016x", rand.Uint64())

	args := []string{"-d", "--name", name}
	defaults := regexp.MustCompile(`^\$\{[A-Z_]+:-(.*)\}$`)
	for k, v := range svc.Environment {
		if m := defaults.FindStringSubmatch(v); m != nil {
			v = m[1]
		}
		args = append(args, "-e", k+"="+v)
	}
	for _, u := range chUserList() {
		lab.pw[u] = "Pw" + uuid.NewString() + "-" + u
		p := filepath.Join(dir, "clickhouse_"+u+"_password")
		if err := os.WriteFile(p, []byte(lab.pw[u]), 0o444); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-v", p+":/run/secrets/clickhouse_"+u+"_password:ro")
	}
	cfg := filepath.Join(root, "deploy", "compose", "clickhouse")
	// The migrator connects through the published port, so its networks are widened for the lab (deploy.LabUsersXML); with the real file the
	// bridge's gateway is refused and the ping below never answers.
	realUsers, err := os.ReadFile(filepath.Join(cfg, "users.xml"))
	if err != nil {
		t.Fatal(err)
	}
	labUsers, err := deploy.LabUsersXML(realUsers)
	if err != nil {
		t.Fatal(err)
	}
	labUsersPath := filepath.Join(dir, "ctrlz-users.xml")
	if err := os.WriteFile(labUsersPath, labUsers, 0o444); err != nil {
		t.Fatal(err)
	}
	args = append(args,
		"-v", filepath.Join(cfg, "ctrlz.xml")+":/etc/clickhouse-server/config.d/ctrlz.xml:ro",
		"-v", labUsersPath+":/etc/clickhouse-server/users.d/ctrlz-users.xml:ro",
		"--ulimit", "nofile=262144:262144",
		"-p", fmt.Sprintf("127.0.0.1:%d:9000", port),
		"--entrypoint", "/bin/sh")
	script := strings.ReplaceAll(svc.Entrypoint[2], "$$", "$")
	if out, err := deploy.DockerRun(context.Background(), deploy.Image("CLICKHOUSE_IMAGE"), args, "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = deploy.Docker(context.Background(), "rm", "-f", name).Run() })
	// database/sql is imported only by the store and the migration runner (TestPgxOnlyWhereItBelongs), so the type of the migrator's
	// handle is never named here.
	mig := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: lab.addr, User: "ctrlz_migrator", Password: secret.New(lab.pw["migrator"])})
	t.Cleanup(func() { _ = mig.Close() })
	testwait.UntilEvery(t, 3*time.Minute, time.Second, "ClickHouse to answer", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return mig.PingContext(ctx) == nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if _, err := migrate.UpAnalytics(ctx, mig); err != nil {
		t.Fatalf("the ClickHouse migrations: %v", err)
	}
	lab.checkTenantTables()
	return lab
}

func (l *chLab) connAs(user string) clickhouse.Conn {
	l.t.Helper()
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{l.addr}, Auth: clickhouse.Auth{Database: "default", Username: "ctrlz_" + user, Password: l.pw[user]},
		DialTimeout: 15 * time.Second,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// The seven tables of tenant data in ClickHouse (3.5): the raw log, the 5-minute counters and the five rollups.
func chTables() []string {
	return []string{"dns_raw", "counts_5m", "agg_counts", "agg_category", "agg_reason", "agg_geo", "agg_domain"}
}

// checkTenantTables walks the schema the way the Postgres side does: every table of database ctrlz that has a tenant_id column (a view
// is not a table of data, its target is) must be in chTables(), and the other way round. A table added by a later migration then fails
// here and is not silently left out of the seed, the counts and the removal checks; whoever adds it extends chTables() and the seed.
func (l *chLab) checkTenantTables() {
	l.t.Helper()
	conn := l.connAs("migrator")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rows, err := conn.Query(ctx, "SELECT c.table FROM system.columns AS c INNER JOIN system.tables AS t ON t.database = c.database AND t.name = c.table "+
		"WHERE c.database = 'ctrlz' AND c.name = 'tenant_id' AND t.engine NOT LIKE '%View' ORDER BY c.table")
	if err != nil {
		l.t.Fatalf("walk the ClickHouse schema: %v", err)
	}
	defer rows.Close()
	var walked []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			l.t.Fatal(err)
		}
		walked = append(walked, name)
	}
	if err := rows.Err(); err != nil {
		l.t.Fatal(err)
	}
	want := slices.Clone(chTables())
	slices.Sort(want)
	if !slices.Equal(walked, want) {
		l.t.Fatalf("the tables of ctrlz with a tenant_id column are %v, the test seeds and counts %v: a table was added or dropped, extend chTables() and the seed", walked, want)
	}
}

// readable is how many rows of the tenant a reader sees in each table. It is read as the migrator, whose row policy shows every tenant,
// so what it counts is what the row policies of the other users filter and what a lightweight DELETE masks.
func (l *chLab) readable(tenant uuid.UUID) map[string]uint64 {
	l.t.Helper()
	conn := l.connAs("migrator")
	out := map[string]uint64{}
	for _, table := range chTables() {
		var n uint64
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := conn.QueryRow(ctx, "SELECT count() FROM ctrlz."+table+" WHERE tenant_id = {t:UUID}", clickhouse.Named("t", tenant.String())).Scan(&n)
		cancel()
		if err != nil {
			l.t.Fatalf("count %s: %v", table, err)
		}
		out[table] = n
	}
	return out
}

// The column lists of the hub's own inserts (internal/hub/hubingest sink.go), so the rows here are written the way the hub writes them.
const (
	insertRaw = "INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, client_id, profile_id, profile2_id, schedule_window_id, qname_norm, qtype, rcode, " +
		"action, decision_stage, ref_kind, decision_ref, location, protocol, source_ip, source_country, source_asn, answer_country, asn, cname_chain, " +
		"config_seq, catalog_version, traffic_cat, latency_us, node_id, ingest_seq, in_domains, ttl_days, ttl_months)"
	insertCounts = "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, client_id, profile_id, profile2_id, protocol, action, refusal, ttl_months, queries)"
	insertCats   = "INSERT INTO ctrlz.agg_category (tenant_id, bucket, endpoint_id, profile_id, profile2_id, action, traffic_cat, ttl_months, queries)"
)

// seed writes one row to each of the three tables the hub writes as ctrlz_ingest, the user it really uses. The materialized views then
// fill the five rollups from them, so every one of the seven tables holds a row of the tenant: dns_raw feeds agg_reason, agg_geo (the
// destination side too, because the answer has a country) and agg_domain, and counts_5m feeds agg_counts. The caller checks that each
// table holds a row, so a view that stops feeding one fails the test and does not make it pass vacuously.
func (l *chLab) seed(tenant, endpoint, profile, profile2 uuid.UUID, rowID uint64) {
	l.t.Helper()
	conn := l.connAs("ingest")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ts := time.Now().UTC().Truncate(time.Second)
	node := uuid.New()

	raw, err := conn.PrepareBatch(ctx, insertRaw)
	if err != nil {
		l.t.Fatalf("prepare dns_raw: %v", err)
	}
	if err := raw.Append(tenant, ts, rowID, endpoint, uuid.Nil, profile, profile2, uuid.Nil, "example.test", uint16(1), uint16(0),
		"block", "filter", "filter", "ads", uint16(1), "doh", netip.MustParseAddr("2001:db8::1"), "IR", uint32(44244), "DE", uint32(24940), []string{},
		uint64(1), uint64(1), uint16(1), uint32(100), node, rowID, uint8(1), uint8(30), uint8(3)); err != nil {
		l.t.Fatalf("append dns_raw: %v", err)
	}
	if err := raw.Send(); err != nil {
		l.t.Fatalf("send dns_raw: %v", err)
	}

	counts, err := conn.PrepareBatch(ctx, insertCounts)
	if err != nil {
		l.t.Fatalf("prepare counts_5m: %v", err)
	}
	if err := counts.Append(tenant, ts, endpoint, uuid.Nil, profile, profile2, "doh", "block", "none", uint8(3), uint64(5)); err != nil {
		l.t.Fatalf("append counts_5m: %v", err)
	}
	if err := counts.Send(); err != nil {
		l.t.Fatalf("send counts_5m: %v", err)
	}

	cats, err := conn.PrepareBatch(ctx, insertCats)
	if err != nil {
		l.t.Fatalf("prepare agg_category: %v", err)
	}
	if err := cats.Append(tenant, ts, endpoint, profile, profile2, "block", uint16(1), uint8(3), uint64(5)); err != nil {
		l.t.Fatalf("append agg_category: %v", err)
	}
	if err := cats.Send(); err != nil {
		l.t.Fatalf("send agg_category: %v", err)
	}
}
