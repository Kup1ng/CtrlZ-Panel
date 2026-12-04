package growth_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// T-378, stage 2 of the growth path (p6-ops 9.10): Postgres on a server of its own, spoken to over TLS with the
// certificate checked (sslmode verify-full), and a streaming replica, with the two-tenant reads run against the replica.
//
// What stands in for the second server: the primary is the harness's Postgres (a container), made to serve TLS and to
// accept a replication login after it started, exactly as an operator would do it with `ALTER SYSTEM` and a line of
// pg_hba.conf; the replica is a second container that takes a base backup of it over TLS and streams from it. The
// services reach either one the way they would in stage 2: CTRLZ_DB_SSLMODE=verify-full, and the authority's certificate
// named by PGSSLROOTCERT (pgx reads it from the environment; the store adds nothing to the DSN). Compose's stage2.yml,
// the ClickHouse side and the services' own containers are not part of this test (docs/growth-path.md says so).

const (
	replUser = "ctrlz_repl"
	tlsDir   = "/var/lib/postgresql/tls"
)

// rootExec runs a command in the primary's container as root and fails the test on a non-zero exit.
func rootExec(ctx context.Context, t *testing.T, user string, script string) {
	t.Helper()
	out, code, err := cluster.Exec(ctx, user, nil, "sh", "-c", script)
	if err != nil || code != 0 {
		t.Fatalf("in the container as %s, %q: exit %d, %v: %s", user, script, code, err, out)
	}
}

// makePrimaryServeTLS installs the server certificate in the primary and turns ssl on by reload, then opens it to one
// replication login over TLS only.
func makePrimaryServeTLS(ctx context.Context, t *testing.T, db *testpg.DB, ca *pgCA, replPW string) {
	t.Helper()
	rootExec(ctx, t, "root", "mkdir -p "+tlsDir)
	for _, f := range []struct {
		name string
		body []byte
		mode int64
	}{{"server.crt", ca.ServerPEM, 0o644}, {"server.key", ca.KeyPEM, 0o600}, {"ca.crt", ca.CertPEM, 0o644}} {
		if err := cluster.CopyIn(ctx, tlsDir+"/"+f.name, f.body, f.mode); err != nil {
			t.Fatalf("copy %s into the primary: %v", f.name, err)
		}
	}
	// The server refuses a key it does not own or that others can read.
	rootExec(ctx, t, "root", "chown -R postgres "+tlsDir+" && chmod 700 "+tlsDir+" && chmod 600 "+tlsDir+"/server.key")
	for _, q := range []string{
		"ALTER SYSTEM SET ssl = on",
		"ALTER SYSTEM SET ssl_cert_file = '" + tlsDir + "/server.crt'",
		"ALTER SYSTEM SET ssl_key_file = '" + tlsDir + "/server.key'",
		"CREATE ROLE " + replUser + " REPLICATION LOGIN PASSWORD '" + replPW + "'",
	} {
		if err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%.40s: %v", q, err)
		}
	}
	// hostssl: a replication login over a plain connection finds no rule and is refused.
	rootExec(ctx, t, "postgres", `echo "hostssl replication `+replUser+` all scram-sha-256" >> "$PGDATA/pg_hba.conf"`)
	if err := db.Exec(ctx, "SELECT pg_reload_conf()"); err != nil {
		t.Fatal(err)
	}
	testwait.UntilEvery(t, time.Minute, 250*time.Millisecond, "the primary to serve TLS after the reload", func() bool {
		var on string
		return db.Scan(ctx, "SHOW ssl", nil, &on) == nil && on == "on"
	})
}

// startReplica runs the second container: it takes a base backup of the primary over TLS (verify-full against the test
// authority, by the name host.docker.internal that the certificate carries) and then runs as a hot standby.
func startReplica(ctx context.Context, primaryPort uint16, replPW string, ca *pgCA) (testcontainers.Container, string, uint16, error) {
	if err := deploy.PinReaper(ctx); err != nil {
		return nil, "", 0, err
	}
	const script = `set -eu
install -d -o postgres -g postgres -m 700 ` + tlsDir + `
install -o postgres -g postgres -m 644 /tmp/stage-ca.crt ` + tlsDir + `/ca.crt
install -o postgres -g postgres -m 644 /tmp/stage-server.crt ` + tlsDir + `/server.crt
install -o postgres -g postgres -m 600 /tmp/stage-server.key ` + tlsDir + `/server.key
install -d -o postgres -g postgres -m 700 "$PGDATA"
gosu postgres pg_basebackup -D "$PGDATA" -R -X stream -c fast
exec gosu postgres postgres -c max_connections=200 -c listen_addresses='*' -c hot_standby=on
`
	file := func(name string, body []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{Reader: bytes.NewReader(body), ContainerFilePath: "/tmp/" + name, FileMode: 0o644}
	}
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:      testpg.DefaultImage(),
			Entrypoint: []string{"bash", "-c", script},
			Env: map[string]string{
				"PGHOST": "host.docker.internal", "PGPORT": fmt.Sprint(primaryPort), "PGUSER": replUser, "PGPASSWORD": replPW,
				"PGSSLMODE": "verify-full", "PGSSLROOTCERT": tlsDir + "/ca.crt",
			},
			Files: []testcontainers.ContainerFile{
				file("stage-ca.crt", ca.CertPEM), file("stage-server.crt", ca.ServerPEM), file("stage-server.key", ca.KeyPEM),
			},
			ExposedPorts: []string{"5432/tcp"},
			// The primary's port is published on the host; the standby reaches it there.
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.ExtraHosts = append(hc.ExtraHosts, "host.docker.internal:host-gateway")
			},
			WaitingFor: wait.ForLog("database system is ready to accept read-only connections").WithStartupTimeout(3 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		return ctr, "", 0, fmt.Errorf("start the replica: %w", err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		return ctr, "", 0, err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := ctr.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return ctr, "", 0, err
	}
	return ctr, host, port.Num(), nil
}

// readCounts counts, for one tenant, the rows it sees in each tenant table, in a read-only transaction through
// WithTenant. A table the role has no grant on is reported in denied, not as a failure.
func readCounts(ctx context.Context, st *store.Store, tenant uuid.UUID, tables []string) (counts map[string]int64, denied map[string]bool, err error) {
	counts, denied = map[string]int64{}, map[string]bool{}
	for _, tb := range tables {
		var n int64
		err := st.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			// The table name comes from tables.yaml, never from a request.
			return tx.DB().QueryRow(tx.Context(), "SELECT count(*) FROM ctrlz."+tb).Scan(&n)
		})
		switch {
		case err == nil:
			counts[tb] = n
		case errors.Is(err, store.ErrPermission):
			denied[tb] = true
		default:
			return nil, nil, fmt.Errorf("%s: %w", tb, err)
		}
	}
	return counts, denied, nil
}

// tenantReadable are the tenant tables the tenant role may read according to grants.yaml: the expectation is taken from
// the reviewed fixture and not from either server, so a replica and a primary that agree on a wrong answer still fail.
func tenantReadable(fx *catalogtest.Fixtures) (readable, unreadable []string) {
	for _, tb := range fx.Tables.Tenant {
		if strings.Contains(fx.Grants.Tables[tb]["tenant"], "S") {
			readable = append(readable, tb)
		} else {
			unreadable = append(unreadable, tb)
		}
	}
	return readable, unreadable
}

func (l *stage2) dsn(host string, port uint16, mode, rootCert string) string {
	s := fmt.Sprintf("host=%s port=%d dbname=%s user=ctrlz_tenant sslmode=%s connect_timeout=10", host, port, l.s.db.Name, mode)
	if rootCert != "" {
		s += " sslrootcert=" + rootCert
	}
	return s
}

// stage2 is the lab of this test.
type stage2 struct {
	s                 *seeded
	ca, other         *pgCA
	caFile, otherFile string
	primaryHost       string
	primaryPort       uint16
	replicaHost       string
	replicaPort       uint16
}

func (l *stage2) open(t *testing.T, host string, port uint16, mode string) (*store.Store, error) {
	t.Helper()
	return store.Open(l.s.ctx, store.Config{
		Host: host, Port: port, Database: l.s.db.Name, Role: store.RoleTenant,
		Password: l.s.db.Password("tenant"), SSLMode: mode, MaxConns: 2,
	})
}

// connect is a bare connection, to look at the handshake: the store hides the driver and sanitizes its errors.
func (l *stage2) connect(host string, port uint16, mode, rootCert string) (*pgx.Conn, error) {
	cc, err := pgx.ParseConfig(l.dsn(host, port, mode, rootCert))
	if err != nil {
		return nil, err
	}
	cc.Password = l.s.db.Password("tenant").Reveal()
	return pgx.ConnectConfig(l.s.ctx, cc)
}

func TestStage2ReplicaOverTLSKeepsTheTenantsApart(t *testing.T) {
	l := &stage2{s: newBare(t, 12*time.Minute), ca: newPGCA(t), other: newPGCA(t)}
	ctx := l.s.ctx
	dir := t.TempDir()
	l.caFile, l.otherFile = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "other.crt")
	for f, b := range map[string][]byte{l.caFile: l.ca.CertPEM, l.otherFile: l.other.CertPEM} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l.primaryHost, l.primaryPort = l.s.db.Addr()
	replPW := uuid.NewString()

	makePrimaryServeTLS(ctx, t, l.s.db, l.ca, replPW)
	ctr, host, port, err := startReplica(ctx, l.primaryPort, replPW, l.ca)
	if ctr != nil {
		t.Cleanup(func() {
			cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = ctr.Terminate(cctx)
		})
	}
	if err != nil {
		if ctr != nil {
			if rd, lerr := ctr.Logs(ctx); lerr == nil {
				var b bytes.Buffer
				_, _ = b.ReadFrom(rd)
				lines := strings.Split(b.String(), "\n")
				t.Logf("the replica's log, last lines:\n%s", strings.Join(lines[max(0, len(lines)-30):], "\n"))
			}
		}
		t.Fatal(err)
	}
	l.replicaHost, l.replicaPort = host, port

	// The link is streaming and runs over TLS: the primary says so itself.
	testwait.UntilEvery(t, time.Minute, 500*time.Millisecond, "the primary to show a streaming standby over TLS", func() bool {
		var n int
		return l.s.db.Scan(ctx, `SELECT count(*) FROM pg_stat_replication r JOIN pg_stat_ssl s ON s.pid = r.pid
			WHERE r.usename = $1 AND r.state = 'streaming' AND s.ssl`, []any{replUser}, &n) == nil && n == 1
	})

	// Written after the standby started: it reaches the standby by streaming and not by the base backup.
	l.s.seed(t)

	fx, err := catalogtest.Load()
	if err != nil {
		t.Fatal(err)
	}
	readable, unreadable := tenantReadable(fx)
	if len(readable) < 20 || len(unreadable) == 0 {
		t.Fatalf("the fixture says the tenant reads %d tables and cannot read %d: a read test over that proves little", len(readable), len(unreadable))
	}

	t.Setenv("PGSSLROOTCERT", l.caFile)
	replica, err := l.open(t, l.replicaHost, l.replicaPort, "verify-full")
	if err != nil {
		t.Fatalf("the services' way in (verify-full, PGSSLROOTCERT) does not reach the replica: %v", err)
	}
	t.Cleanup(replica.Close)
	primary, err := l.open(t, l.primaryHost, l.primaryPort, "verify-full")
	if err != nil {
		t.Fatalf("verify-full does not reach the primary: %v", err)
	}
	t.Cleanup(primary.Close)

	// Wait for the replay of the seed, then run the two-tenant reads on both servers.
	testwait.UntilEvery(t, 2*time.Minute, time.Second, "the standby to replay the seed", func() bool {
		c, _, err := readCounts(ctx, replica, l.s.B.Tenant, []string{"tenants"})
		return err == nil && c["tenants"] == 1
	})
	for name, st := range map[string]*store.Store{"primary": primary, "replica": replica} {
		for who, tenant := range map[string]uuid.UUID{"A": l.s.A.Tenant, "B": l.s.B.Tenant} {
			counts, denied, err := readCounts(ctx, st, tenant, fx.Tables.Tenant)
			if err != nil {
				t.Fatalf("%s as tenant %s: %v", name, who, err)
			}
			for _, tb := range readable {
				// One row of each tenant is in every table: a tenant that sees two is reading the other's, and one that
				// sees none is reading a table that has not replayed.
				if counts[tb] != 1 {
					t.Errorf("%s: tenant %s sees %d rows of %s, want exactly its own one", name, who, counts[tb], tb)
				}
			}
			for _, tb := range unreadable {
				if !denied[tb] {
					t.Errorf("%s: tenant %s could read %s, which grants.yaml gives it no right on", name, who, tb)
				}
			}
		}
	}
	// The rows were really two per table: a count of one is the policy at work and not an empty table.
	for _, tb := range readable {
		var n int64
		if err := l.s.db.Scan(ctx, "SELECT count(*) FROM ctrlz."+tb, nil, &n); err != nil {
			t.Fatal(err)
		}
		if n != 2 {
			t.Errorf("the primary holds %d rows of %s, the seed writes 2", n, tb)
		}
	}

	// It is a standby: the same call that works on the primary is refused for a read-write transaction.
	inStandby := func(st *store.Store) string {
		var v string
		if err := st.WithTenant(ctx, l.s.A.Tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			return tx.DB().QueryRow(tx.Context(), "SHOW in_hot_standby").Scan(&v)
		}); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if inStandby(replica) != "on" || inStandby(primary) != "off" {
		t.Error("in_hot_standby is not on for the replica and off for the primary")
	}
	ran := false
	if err := primary.WithTenant(ctx, l.s.A.Tenant, store.TxOpts{}, func(store.Tx) error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("a read-write transaction on the primary: ran %v, %v", ran, err)
	}
	ran = false
	if err := replica.WithTenant(ctx, l.s.A.Tenant, store.TxOpts{}, func(store.Tx) error { ran = true; return nil }); err == nil || ran {
		t.Errorf("a read-write transaction on the replica: ran %v, error %v; a standby must refuse it", ran, err)
	}

	t.Run("verify-full checks the chain and the name", func(t *testing.T) {
		// The right authority and a name the certificate carries: TLS, on the replica and on the primary.
		for name, addr := range map[string]struct {
			h string
			p uint16
		}{"replica": {l.replicaHost, l.replicaPort}, "primary": {l.primaryHost, l.primaryPort}} {
			c, err := l.connect(addr.h, addr.p, "verify-full", l.caFile)
			if err != nil {
				t.Errorf("%s: verify-full with the right authority: %v", name, err)
				continue
			}
			if _, ok := c.PgConn().Conn().(*tls.Conn); !ok {
				t.Errorf("%s: the connection is not TLS", name)
			}
			_ = c.Close(ctx)
		}
		// Another authority: refused, and by the certificate check and not by something else.
		if _, err := l.connect(l.replicaHost, l.replicaPort, "verify-full", l.otherFile); err == nil || !strings.Contains(err.Error(), "x509") {
			t.Errorf("verify-full with an authority that did not sign the certificate: %v", err)
		}
		// The right authority and a name the certificate lacks. sslmode require reaches the same server by that name, so
		// the refusal of verify-full is the name's.
		c, err := l.connect("127.0.0.2", l.replicaPort, "require", "")
		if err != nil {
			t.Skipf("127.0.0.2 does not reach the published port on this host: %v", err)
		}
		_ = c.Close(ctx)
		if _, err := l.connect("127.0.0.2", l.replicaPort, "verify-full", l.caFile); err == nil || !strings.Contains(err.Error(), "x509") {
			t.Errorf("verify-full to a name the certificate does not carry: %v", err)
		}
		// The store, which the services use, fails to open with the wrong authority too.
		t.Setenv("PGSSLROOTCERT", l.otherFile)
		if st, err := l.open(t, l.replicaHost, l.replicaPort, "verify-full"); err == nil {
			st.Close()
			t.Error("the store opened against a certificate of another authority")
		}
	})
}
