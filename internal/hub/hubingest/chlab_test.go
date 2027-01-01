package hubingest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
// ctrlz.xml, with the real migrations applied, for the fault and load tests of P5 11.5 and 11.6. It is the lab of internal/lint
// (clickhouseLab) with two differences the hub's tests need: the native port is published on a fixed loopback port, so the address
// survives a stop and a start, and the container can be stopped, killed and started. It needs Docker and runs on GitHub only (D69).
type chLab struct {
	t    *testing.T
	name string
	addr string
	pw   map[string]string
	// ping asks the migrator's connection whether the server answers. The *sql.DB itself stays inside startCHLab: database/sql is imported only
	// by the store and the migration runner (TestPgxOnlyWhereItBelongs), and nothing else here needs the type.
	ping func(context.Context) error
	// migrate applies the migrations that are not applied yet, through the same connection and for the same reason.
	migrate func(context.Context) error
}

// labSetup is what a test changes of the lab before the server starts.
type labSetup struct {
	// flags are more flags of docker run.
	flags []string
	// upTo is the last migration applied; zero applies them all.
	upTo int64
}

type labOption func(*labSetup)

// withTmpfs puts a volume of the container on a small file system of its own, which a test can fill without touching the host's.
func withTmpfs(path, size string) labOption {
	return func(s *labSetup) { s.flags = append(s.flags, "--tmpfs", path+":rw,size="+size) }
}

// withMemory gives the container the memory limit of a profile, with no swap on top. ClickHouse reads it when it starts: under
// 4 GiB it gives freed pages back to the kernel at once, and a container without a limit shows it the host's memory, where it keeps
// them for 5 s and counts them as resident. That is another server than the product's, even with the product's numbers.
func withMemory(limit string) labOption {
	return func(s *labSetup) { s.flags = append(s.flags, "--memory", limit, "--memory-swap", limit) }
}

// withSchemaUpTo leaves the server as a migration that failed after that version leaves it.
func withSchemaUpTo(version int64) labOption { return func(s *labSetup) { s.upTo = version } }

func chUserList() []string {
	return []string{"migrator", "ingest", "api", "preview", "janitor", "backup"}
}

func repoRootOf(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	// internal/hub/hubingest/chlab_test.go
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func startCHLab(t *testing.T, opts ...labOption) *chLab {
	t.Helper()
	var setup labSetup
	for _, o := range opts {
		o(&setup)
	}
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
	// A fixed loopback port: a container started again keeps it, which a random published port does not.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	lab.addr = fmt.Sprintf("127.0.0.1:%d", port)
	lab.name = fmt.Sprintf("ctrlz-ch-test-%016x", rand.Uint64())

	args := []string{"-d", "--name", lab.name}
	defaults := regexp.MustCompile(`^\$\{[A-Z_]+:-(.*)\}$`)
	for k, v := range svc.Environment {
		if m := defaults.FindStringSubmatch(v); m != nil {
			v = m[1]
		}
		// The server run (11.6) gives the numbers of the profile it measures: CH_MEMORY and the like in the test's own environment win.
		if o := os.Getenv(k); o != "" && strings.HasPrefix(k, "CH_") {
			v = o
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
	// The migrator connects through the published port, so its networks are widened for the lab (deploy.LabUsersXML).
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
	network, err := labNetworkFlags(os.Getenv(envLabNetwork))
	if err != nil {
		t.Fatal(err)
	}
	args = append(args, network...)
	args = append(args, setup.flags...)
	script := strings.ReplaceAll(svc.Entrypoint[2], "$$", "$")
	if out, err := deploy.DockerRun(context.Background(), deploy.Image("CLICKHOUSE_IMAGE"), args, "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	// -v takes the data volume the image declares with the container, so that a run leaves nothing behind.
	t.Cleanup(func() { _ = deploy.Docker(context.Background(), "rm", "-f", "-v", lab.name).Run() })
	mig := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: lab.addr, User: "ctrlz_migrator", Password: secret.New(lab.pw["migrator"])})
	lab.ping = mig.PingContext
	t.Cleanup(func() { _ = mig.Close() })
	lab.waitReady()
	if err := awaitGate(os.Getenv(envLabGate), labGateWait, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	lab.migrate = func(ctx context.Context) error {
		_, err := migrate.UpAnalytics(ctx, mig)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if setup.upTo > 0 {
		_, err = migrate.UpAnalyticsTo(ctx, mig, setup.upTo)
	} else {
		err = lab.migrate(ctx)
	}
	if err != nil {
		t.Fatalf("the ClickHouse migrations: %v", err)
	}
	return lab
}

// shell runs a script in the server's container as root and returns what it printed.
func (l *chLab) shell(script string) string {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := deploy.Docker(ctx, "exec", l.name, "sh", "-c", script).CombinedOutput()
	if err != nil {
		l.t.Fatalf("docker exec %q: %v\n%s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

// waitReady waits until the migrator can run a statement.
func (l *chLab) waitReady() {
	l.t.Helper()
	testwait.UntilEvery(l.t, 3*time.Minute, time.Second, "ClickHouse to answer", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return l.ping(ctx) == nil
	})
}

func (l *chLab) stop() {
	l.t.Helper()
	if out, err := deploy.Docker(context.Background(), "stop", "-t", "60", l.name).CombinedOutput(); err != nil {
		l.t.Fatalf("docker stop: %v\n%s", err, out)
	}
}

func (l *chLab) kill() {
	l.t.Helper()
	if out, err := deploy.Docker(context.Background(), "kill", l.name).CombinedOutput(); err != nil {
		l.t.Fatalf("docker kill: %v\n%s", err, out)
	}
}

func (l *chLab) start() {
	l.t.Helper()
	if out, err := deploy.Docker(context.Background(), "start", l.name).CombinedOutput(); err != nil {
		l.t.Fatalf("docker start: %v\n%s", err, out)
	}
	l.waitReady()
}

// sink is the hub's own writer user.
func (l *chLab) sink() *CH {
	l.t.Helper()
	ch, err := OpenCH(l.addr, "ctrlz_ingest", l.pw["ingest"])
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = ch.Close() })
	return ch
}

// reader is the migrator, whose policy reads every tenant: the reference every test compares with.
func (l *chLab) reader() clickhouse.Conn { return l.connAs("migrator") }

// janitor is the one user that may read system.parts (users.xml), which ctrlz.xml closes to everyone else: the measure of the stored
// bytes of the load run goes through it, so the lab does not widen any grant to take it.
func (l *chLab) janitor() clickhouse.Conn { return l.connAs("janitor") }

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

// count runs a statement that returns one number, retrying while the server is still restarting. The number has to be a UInt64, as
// count() and sum() of the lab's tables are: the driver converts no other type, and a bare literal such as 7 is a UInt8. A wait that
// ends prints the last answer, so that a statement the lab can never scan does not read as a server that was not reached.
func (l *chLab) count(conn clickhouse.Conn, query string, args ...any) uint64 {
	l.t.Helper()
	var n uint64
	var last error
	if !testwait.Holds(time.Minute, 500*time.Millisecond, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		last = conn.QueryRow(ctx, query, args...).Scan(&n)
		return last == nil
	}) {
		l.t.Fatalf("timed out after %v waiting for the statement %s: %v", time.Minute, query, last)
	}
	return n
}
