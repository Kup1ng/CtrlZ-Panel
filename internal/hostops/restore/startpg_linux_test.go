//go:build linux

package restore

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// TestRestoreDatabasesStartOnARealBase starts every PostgreSQL that a restore and a rehearsal start, with the shipped scripts on the pinned image, on a
// pg_basebackup of a database started the way the Compose service is, and reads its rows (T-353). The three `docker run` lines had never run anywhere: each
// went through the image's docker-entrypoint.sh, which looks for a database at PGDATA and not at -D, so no recovery, scratch or rehearsal server started.
//
// The scripts use fixed container names and host paths and mount tmpfs, so the test runs only where CTRLZ_CI=1, on a machine with no panel, and re-runs
// itself under sudo there.
//
// Mutations it catches:
//   - recover-start without `--entrypoint postgres`: the recovery container ends before it promotes;
//   - recover-start without `-c hot_standby=off`: recovery stops with "insufficient parameter settings", since the backed-up server runs the standard
//     profile's max_connections and the release's postgresql.conf sets none;
//   - scratch-start or `host-rehearsal.sh start` without `--entrypoint postgres`: the script says the database did not start;
//   - writeFile0644 without its chmod: under the umask 077 of this test the rehearsal database cannot read its pg_hba.conf;
//   - a ch-start that the real ClickHouse image does not take (no other test runs that verb): the rig's ClickHouse does not start.
func TestRestoreDatabasesStartOnARealBase(t *testing.T) {
	if os.Getenv("CTRLZ_CI") != "1" {
		t.Skip("starts real containers as root under fixed names: runs where CTRLZ_CI=1, on a throwaway machine")
	}
	if os.Geteuid() != 0 {
		rerunAsRoot(t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	// Before the cleanup is registered: on a machine that fails this, nothing may be removed either.
	refuseAMachineThatMayHoldAPanel(ctx, t)

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	diag := &startDiag{kept: map[string]string{}}
	backupScript := filepath.Join(root, "scripts", "host-backup.sh")
	rehearsalScript := filepath.Join(root, "scripts", "host-rehearsal.sh")
	t.Cleanup(func() { removeRig(t, diag, backupScript, rehearsalScript) })

	pgImage, chImage := deploy.Image("POSTGRES_IMAGE"), deploy.Image("CLICKHOUSE_IMAGE")
	for _, ref := range []string{pgImage, chImage} {
		if err := deploy.EnsureImage(ctx, ref); err != nil {
			t.Fatal(err)
		}
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := seal.ParseRecipients([]byte(id.Recipient().String() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(work, "repo")
	plan, lines := backUpARealDatabase(ctx, t, root, work, repo, pgImage, rc)

	// The restore runs under the umask of a hardened server: what a container reads has to be given its mode, not left to the umask.
	old := setUmask(0o077)
	defer setUmask(old)

	h := &RealHost{
		Run: diag, Script: backupScript, RehearsalScript: rehearsalScript,
		PGData: filepath.Join(work, "restored", "18", "docker"), ConfDir: filepath.Join(root, "deploy", "compose", "postgres"),
		Feed: DefaultFeed, Ops: filepath.Join(work, "ops"), Poll: 500 * time.Millisecond,
		ImageOf: func(_ context.Context, service string) (string, error) {
			switch service {
			case "postgres":
				return pgImage, nil
			case "clickhouse":
				return chImage, nil
			}
			return "", errors.New("the test has no image for the service " + service)
		},
		Secrets: SecretsConfig{ReleaseDir: func() string { return root }},
	}
	cfg := Config{Repo: repo, Ops: h.Ops, Identities: []age.Identity{id}, Poll: 500 * time.Millisecond}

	// `restore tenant` (9.9): recover-start, then scratch-start.
	sc := h.ForScratch()
	cfg.Host = sc
	if err := cfg.RecoverScratch(ctx, plan, lines); err != nil {
		t.Fatalf("recover-start of a tenant restore: %v", err)
	}
	if err := sc.ScratchStart(ctx); err != nil {
		t.Fatalf("scratch-start: %v", err)
	}
	wantRows(ctx, t, sc, "the scratch database")
	if err := sc.ScratchAmcheck(ctx); err != nil {
		t.Errorf("scratch-amcheck: %v", err)
	}
	if err := sc.ScratchStop(ctx); err != nil {
		t.Fatalf("scratch-stop: %v", err)
	}

	// `restore rehearse` (9.10): the same recovery, the server of check 2 by scratch-start, then the rig's own database by host-rehearsal.sh.
	r := h.ForRehearsal()
	cfg.Host = r
	if err := cfg.RecoverScratch(ctx, plan, lines); err != nil {
		t.Fatalf("recover-start of a rehearsal: %v", err)
	}
	if err := r.ScratchStart(ctx); err != nil {
		t.Fatalf("scratch-start of check 2: %v", err)
	}
	wantRows(ctx, t, r, "the database of check 2")
	if err := r.RehearsalStart(ctx); err != nil {
		t.Fatalf("host-rehearsal.sh start: %v", err)
	}
	wantRows(ctx, t, r, "the rehearsal database")
	// A role that a one-off logs in as, with the password that setpw read from its file inside the container.
	login := `PGPASSWORD="$(cat /run/rehearsal-pw/compiler)" psql -h /var/run/postgresql -U ctrlz_compiler -d ctrlz -X -At -c 'SELECT current_user'`
	out, err := deploy.Docker(ctx, "exec", RehearsalContainer, "sh", "-c", login).Output()
	if err != nil || strings.TrimSpace(string(out)) != "ctrlz_compiler" {
		t.Errorf("ctrlz_compiler cannot log in to the rehearsal database: %q, %v", out, err)
	}

	// The ClickHouse of the same script (check 7 on a machine with no panel).
	if err := r.RehearsalCHStart(ctx); err != nil {
		t.Fatalf("host-rehearsal.sh ch-start: %v", err)
	}
	names, err := r.RehearsalCHRun(ctx, "SELECT name FROM system.databases WHERE name = 'ctrlz';\n")
	if err != nil || strings.TrimSpace(names) != "ctrlz" {
		t.Errorf("the rig's ClickHouse does not answer with its database: %q, %v", names, err)
	}
	if err := r.RehearsalCHStop(ctx); err != nil {
		t.Errorf("ch-stop: %v", err)
	}
	if err := r.SweepRehearsal(ctx); err != nil {
		t.Errorf("teardown of the rehearsal: %v", err)
	}
}

// TestPostgresStartsOverTheLockFilesOfAKilledContainer kills a database that runs under the shipped entrypoint and starts the same container again, with a
// lock file that names a PID which is alive in the new life (GitHub run 51702224912: after a power cut Postgres never came back).
//
// Why each case collides: the entrypoint's shell is PID 1 and starts Postgres (PID P), then the shell that restarts the watchdog (P+1), which starts the
// watchdog (P+2, or a little more when the image's own script forks first, so it is looked up). Both live as long as the container and belong to the server
// user, and Postgres accepts a PID that is alive only when it is its own or its parent's. A real cut can leave such a number: the first life runs more
// commands before Postgres (it hands new directories to the server user), so P is larger there than in every later life.
//
// Mutation it catches: entrypoint.sh without the removal of both files. Postgres ends with "lock file already exists", and so does the container.
func TestPostgresStartsOverTheLockFilesOfAKilledContainer(t *testing.T) {
	if os.Getenv("CTRLZ_CI") != "1" {
		t.Skip("starts a real container as root under a fixed name: runs where CTRLZ_CI=1, on a throwaway machine")
	}
	if os.Geteuid() != 0 {
		rerunAsRoot(t) // the server's directories belong to its own user, and only root removes them again
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	image := deploy.Image("POSTGRES_IMAGE")
	if err := deploy.EnsureImage(ctx, image); err != nil {
		t.Fatal(err)
	}
	const name = "ctrlz-startpg-killed"
	startComposePostgres(ctx, t, root, t.TempDir(), name, image)

	docker := func(args ...string) string {
		t.Helper()
		out, err := deploy.Docker(ctx, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	inside := func(script string, args ...string) string {
		t.Helper()
		return docker(append([]string{"exec", "-u", "postgres", name, "sh", "-c", script, "sh"}, args...)...)
	}
	killAndStart := func() {
		t.Helper()
		docker("kill", "--signal", "KILL", name)
		docker("wait", name)
		docker("start", name)
		waitForServer(ctx, t, name, time.Minute)
	}
	// The second life is the first whose numbers the next one repeats (see above).
	killAndStart()

	for _, owner := range []string{"/ctrlz-postgres/entrypoint.sh", "/ctrlz-postgres/watchdog.sh"} {
		server, err := strconv.Atoi(inside(`head -n 1 "$PGDATA/postmaster.pid"`))
		if err != nil || server < 2 {
			t.Fatalf("the PID of the server: %d, %v", server, err)
		}
		held := 0
		for pid := server + 1; pid <= server+10 && held == 0; pid++ {
			if cmd := inside(`tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null || :`, strconv.Itoa(pid)); strings.HasPrefix(cmd, "sh "+owner) {
				held = pid
			}
		}
		if held == 0 {
			t.Fatalf("no process of %s stands behind the server (PID %d): the case would collide with nothing", owner, server)
		}
		t.Logf("the server is PID %d, and %s has PID %d", server, owner, held)
		// The server is stopped first: it reads its file once a minute and shuts itself down, files and all, when the PID is not its own.
		inside(`kill -STOP "$1"
			for f in "$PGDATA/postmaster.pid" /var/run/postgresql/.s.PGSQL.5432.lock; do
				sed -i "1s/.*/$2/" "$f" && [ "$(head -n 1 "$f")" = "$2" ] || exit 1
			done`, strconv.Itoa(server), strconv.Itoa(held))
		killAndStart()
	}
}

// rerunAsRoot runs this test again in a child under sudo (the runner's user has it with no password) and shows what the child printed. A child that
// reports no pass is a failure, so a child that ran nothing cannot stand for one.
func rerunAsRoot(t *testing.T) {
	t.Helper()
	if os.Getenv("CTRLZ_RESTORE_AS_ROOT") == "1" {
		t.Fatal("the run under sudo is not root")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-c", `exec sudo -n env CTRLZ_CI=1 CTRLZ_RESTORE_AS_ROOT=1 "$0" "$@"`, self,
		"-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1", "-test.timeout=18m")
	out, err := cmd.CombinedOutput()
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		t.Log("as root| " + line)
	}
	if err != nil {
		t.Fatalf("the run as root failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatal("the run as root reported no pass")
	}
}

// rigContainers are the names that host-backup.sh and host-rehearsal.sh give their containers.
func rigContainers() []string {
	return []string{"ctrlz-restore", "ctrlz-scratch", RehearsalContainer, "ctrlz-rehearsal-oneoff", "ctrlz-rehearsal-ch"}
}

// refuseAMachineThatMayHoldAPanel stops before anything is touched where the fixed names and paths of the scripts could be a real installation's.
func refuseAMachineThatMayHoldAPanel(ctx context.Context, t *testing.T) {
	t.Helper()
	for _, p := range []string{"/etc/ctrlz", "/opt/ctrlz", "/var/lib/docker/volumes/ctrlz_pgdata", DefaultFeed, DefaultRehearsalDir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is there: this machine may hold a panel, and the test would remove its restore containers", p)
		}
	}
	out, err := deploy.Docker(ctx, "ps", "-a", "--format", "{{.Names}}").Output()
	if err != nil {
		t.Fatalf("docker ps: %v", err)
	}
	for _, n := range strings.Fields(string(out)) {
		if slices.Contains(rigContainers(), n) {
			t.Fatalf("a container %s exists already", n)
		}
	}
}

// startDiag is the real runner of the host tool. It keeps the log of a container before a verb removes it, for the report of a failure.
type startDiag struct {
	hostexec.Runner
	kept map[string]string
}

func (d *startDiag) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if len(args) >= 2 {
		switch args[1] {
		case "recover-stop":
			d.keep(ctx, "ctrlz-restore")
		case "teardown":
			d.keep(ctx, RehearsalContainer)
			d.keep(ctx, "ctrlz-rehearsal-ch")
		case "ch-stop":
			d.keep(ctx, "ctrlz-rehearsal-ch")
		}
	}
	return d.Runner.Run(ctx, name, args...)
}

func (d *startDiag) keep(ctx context.Context, container string) {
	out, err := deploy.Docker(context.WithoutCancel(ctx), "logs", "--tail", "40", container).CombinedOutput()
	if err == nil && len(out) > 0 {
		d.kept[container] = string(out)
	}
}

// removeRig takes down whatever a run left, after the logs of a failed one are printed.
func removeRig(t *testing.T, diag *startDiag, backupScript, rehearsalScript string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if t.Failed() {
		for _, n := range rigContainers() {
			diag.keep(ctx, n)
		}
		for n, l := range diag.kept {
			t.Logf("docker logs %s:\n%s", n, l)
		}
	}
	for _, n := range rigContainers() {
		_ = deploy.Docker(ctx, "rm", "-f", "-v", n).Run()
	}
	_, _ = diag.Runner.Run(ctx, "sh", rehearsalScript, "teardown")
	_, _ = diag.Runner.Run(ctx, "sh", backupScript, "feed-remove")
}

// backUpARealDatabase starts PostgreSQL the way the Compose service `postgres` does (its entrypoint, configuration, bootstrap, archive_command and the
// standard profile's connection limits), takes the base with the pg_basebackup arguments of the `basebackup` verb, and writes one more row afterwards, so
// that a restore has to replay the archive to have it. The base and the archived WAL are sealed into a repository as the host tool lays it out.
func backUpARealDatabase(ctx context.Context, t *testing.T, root, work, repo, image string, rc *seal.Recipients) (Plan, []catalog.Line) {
	t.Helper()
	const name = "ctrlz-startpg-primary"
	queue, staging := startComposePostgres(ctx, t, root, work, name, image)

	inside := func(cmd ...string) string {
		t.Helper()
		out, err := deploy.Docker(ctx, append([]string{"exec", "-u", "postgres", name}, cmd...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s in the database to back up: %v: %s", cmd[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	psql := func(db, sql string) string {
		t.Helper()
		return inside("psql", "-h", "/var/run/postgresql", "-U", "postgres", "-d", db, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", sql)
	}
	psql("ctrlz", "CREATE TABLE restore_probe (id int PRIMARY KEY, note text NOT NULL)")
	psql("ctrlz", "INSERT INTO restore_probe VALUES (1, 'before the base')")
	// archive.sh drops every file until the host has made .on.
	inside("touch", "/walarchive/.on")
	inside("pg_basebackup", "-U", "postgres", "-D", "/backup-staging/base", "-F", "t", "-X", "stream", "--manifest-checksums=SHA256", "-c", "fast")
	psql("ctrlz", "INSERT INTO restore_probe VALUES (2, 'after the base')")
	last := psql("postgres", "SELECT pg_walfile_name(pg_current_wal_lsn())")
	psql("postgres", "SELECT pg_switch_wal()")
	for deadline := time.Now().Add(2 * time.Minute); ; {
		if _, err := os.Stat(filepath.Join(queue, last)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the segment with the second row was not archived")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if out, err := deploy.Docker(ctx, "stop", "-t", "60", name).CombinedOutput(); err != nil {
		t.Fatalf("stopping the database that was backed up: %v: %s", err, out)
	}

	var lines []catalog.Line
	ents, err := os.ReadDir(queue)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		l := catalog.Line{N: int64(len(lines) + 1), Kind: catalog.KindWAL, Name: e.Name() + ".zst.age", Timeline: 1}
		sealInto(t, repo, &l, filepath.Join(queue, e.Name()), rc)
		lines = append(lines, l)
	}

	// The base object is one tar of the three files of pg_basebackup, in this order (package backup writes it, and imports this package).
	plain := filepath.Join(work, "base.plain")
	f, err := os.Create(plain)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for _, n := range []string{"base.tar", "pg_wal.tar", "backup_manifest"} {
		in, err := os.Open(filepath.Join(staging, "base", n))
		if err != nil {
			t.Fatal(err)
		}
		st, err := in.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o600, Size: st.Size()}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(tw, in); err != nil {
			t.Fatal(err)
		}
		in.Close()
	}
	if err := errors.Join(tw.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	base := catalog.Line{N: int64(len(lines) + 1), Kind: catalog.KindBase, Name: "base-20260101T000000Z-1.zst.age", Timeline: 1}
	sealInto(t, repo, &base, plain, rc)
	return Plan{Timeline: 1, Base: base}, append(lines, base)
}

// startComposePostgres starts PostgreSQL the way the Compose service `postgres` does, on directories under work, waits until it answers, and gives the
// directories of its WAL queue and of the base backups. The container is removed at the end of the test.
func startComposePostgres(ctx context.Context, t *testing.T, root, work, name, image string) (queue, staging string) {
	t.Helper()
	compose := filepath.Join(root, "deploy", "compose")
	secrets, pgdata := filepath.Join(work, "secrets"), filepath.Join(work, "pgdata")
	queue, staging = filepath.Join(work, "walarchive"), filepath.Join(work, "staging")
	for _, d := range []string{secrets, queue, staging, pgdata} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []string{"superuser", "migrator", "tenant", "hub", "compiler", "worker", "keytool", "domain_apply", "admin"} {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatal(err)
		}
		if err := writeFile0644(filepath.Join(secrets, "pg_"+role+"_password"), []byte(hex.EncodeToString(b[:]))); err != nil {
			t.Fatal(err)
		}
	}
	env, err := os.ReadFile(filepath.Join(compose, "profiles", "standard.env"))
	if err != nil {
		t.Fatal(err)
	}
	profile := map[string]string{}
	for _, line := range strings.Split(string(env), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
			profile[k] = v
		}
	}
	conns, err := strconv.Atoi(profile["PG_MAX_CONNECTIONS"])
	if err != nil {
		t.Fatalf("PG_MAX_CONNECTIONS of the standard profile: %v", err)
	}
	// Above PostgreSQL's default of 100 whatever the profile says: the recovery server runs the default.
	conns = max(conns, 150)

	_ = deploy.Docker(ctx, "rm", "-f", "-v", name).Run()
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := deploy.Docker(context.Background(), "logs", "--tail", "40", name).CombinedOutput()
			t.Logf("docker logs %s:\n%s", name, out)
		}
		_ = deploy.Docker(context.Background(), "rm", "-f", "-v", name).Run()
	})
	flags := []string{
		"-d", "--name", name, "--network", "none", "--security-opt", "no-new-privileges",
		"--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "FOWNER", "--cap-add", "DAC_OVERRIDE",
		"-e", "POSTGRES_USER=postgres", "-e", "POSTGRES_DB=postgres", "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/pg_superuser_password", "-e", "CTRLZ_DB_NAME=ctrlz",
		"-v", secrets + ":/run/secrets:ro", "-v", queue + ":/walarchive", "-v", staging + ":/backup-staging", "-v", pgdata + ":/var/lib/postgresql",
		"-v", filepath.Join(root, "migrations", "postgres", "bootstrap") + ":/ctrlz-bootstrap:ro",
		"-v", filepath.Join(compose, "postgres", "initdb") + ":/docker-entrypoint-initdb.d:ro",
		"-v", filepath.Join(compose, "postgres", "postgresql.conf") + ":/etc/postgresql/postgresql.conf:ro",
		"-v", filepath.Join(compose, "postgres", "pg_hba.conf") + ":/etc/postgresql/pg_hba.conf:ro",
		"-v", filepath.Join(compose, "postgres", "entrypoint.sh") + ":/ctrlz-postgres/entrypoint.sh:ro",
		"-v", filepath.Join(compose, "postgres", "watchdog.sh") + ":/ctrlz-postgres/watchdog.sh:ro",
		"-v", filepath.Join(compose, "postgres", "archive.sh") + ":/ctrlz-postgres/archive.sh:ro",
	}
	for _, k := range slices.Sorted(maps.Keys(profile)) {
		if strings.HasPrefix(k, "CTRLZ_PG_CONN_") {
			flags = append(flags, "-e", k+"="+profile[k])
		}
	}
	flags = append(flags, "--entrypoint", "sh")
	if out, err := deploy.DockerRun(ctx, image, flags, "/ctrlz-postgres/entrypoint.sh", "postgres", "-c", "config_file=/etc/postgresql/postgresql.conf",
		"-c", "max_connections="+strconv.Itoa(conns)).CombinedOutput(); err != nil {
		t.Fatalf("starting %s: %v: %s", name, err, out)
	}
	waitForServer(ctx, t, name, 3*time.Minute)
	return queue, staging
}

// waitForServer waits until the real server of a container answers. The image's first-start server answers the socket too, with listen_addresses empty,
// and is shut down before the real one starts. A container that has ended is a failure at once.
func waitForServer(ctx context.Context, t *testing.T, name string, limit time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(limit); ; {
		out, err := deploy.Docker(ctx, "exec", "-u", "postgres", name, "psql", "-h", "/var/run/postgresql", "-X", "-At", "-c", "SHOW listen_addresses").Output()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			return
		}
		running, _ := deploy.Docker(ctx, "inspect", "--format", "{{.State.Running}}", name).Output()
		if time.Now().After(deadline) || strings.TrimSpace(string(running)) != "true" {
			t.Fatalf("the database %s did not start", name)
		}
		time.Sleep(time.Second)
	}
}

// sealInto seals the file src into the object that the line l names in the repository, and writes the object's measures into l.
func sealInto(t *testing.T, repo string, l *catalog.Line, src string, rc *seal.Recipients) {
	t.Helper()
	p := filepath.Join(repo, filepath.FromSlash(catalog.ObjectPath(*l)))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	res, err := seal.Seal(f, in, rc)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	l.Size, l.SHA256 = res.CipherSize, res.CipherSHA256
	if l.Kind == catalog.KindWAL {
		l.Plain = res.PlainSHA256
	}
}

// wantRows reads from a started copy the row that the base holds and the row that only the archived WAL holds, and checks that the server is on the
// timeline that the promotion made.
func wantRows(ctx context.Context, t *testing.T, h *RealHost, what string) {
	t.Helper()
	got, err := h.ScratchRun(ctx, "SELECT note FROM restore_probe ORDER BY id;\nSELECT timeline_id FROM pg_control_checkpoint();\n")
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if want := "before the base\nafter the base\n2\n"; got != want {
		t.Fatalf("%s holds %q, want %q", what, got, want)
	}
}
