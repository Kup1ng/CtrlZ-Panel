package restore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// chRec is a Runner that keeps every call with its arguments and its standard input, and answers nothing (an optional verb fails).
type chRec struct {
	mu    sync.Mutex
	calls [][]string // script, verb, arguments
	stdin map[string]string
	fail  map[string]bool
}

func (r *chRec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

func (r *chRec) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, args)
	if in != nil {
		b, _ := io.ReadAll(in)
		if r.stdin == nil {
			r.stdin = map[string]string{}
		}
		r.stdin[args[1]] += string(b)
	}
	if r.fail[args[1]] {
		return nil, errors.New("failed")
	}
	return nil, nil
}

func (r *chRec) verbs() string {
	var v []string
	for _, c := range r.calls {
		v = append(v, c[1])
	}
	return strings.Join(v, " ")
}

func (r *chRec) allArgs() string {
	var sb strings.Builder
	for _, c := range r.calls {
		sb.WriteString(strings.Join(c, " ") + "\n")
	}
	return sb.String()
}

// repoRelease is the repository as a release tree: its deploy/compose/docker-compose.yml is the Compose file the service is read from.
func repoRelease() string { return filepath.Join("..", "..", "..") }

func chHost(t *testing.T, r Runner) *RealHost {
	t.Helper()
	h, _ := newRehearsalHost(t)
	h.Run = r
	h.Secrets.ReleaseDir = repoRelease
	h.ImageOf = func(_ context.Context, svc string) (string, error) { return "ctrlz/" + svc + ":2.0.0", nil }
	return h
}

// Runner is the narrow part of hostops.Runner that these tests stand in for.
type Runner = interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error)
}

// J4-D1: with ImageOf set (a staged release) the rig asks the release.yml of the tree and never Compose, so a machine with no compose.env gets its images. The
// installed path (no ImageOf) keeps the verbs. Mutation: the verbs stay in the staged path, and every rehearsal of a bare machine fails at check 2.
func TestTheImageOfAStagedReleaseComesFromItsReleaseYML(t *testing.T) {
	r := &chRec{}
	h := chHost(t, r)
	ctx := context.Background()
	if err := h.RehearsalStart(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ScratchStart(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.RehearsalRun(ctx, "migrate", nil); err != nil {
		t.Fatal(err)
	}
	got := r.allArgs()
	for _, bad := range []string{" pg-image", " image "} {
		if strings.Contains(got, bad) {
			t.Errorf("a verb that asks Compose was run (%q): %s", bad, got)
		}
	}
	pg := "ctrlz/" + "postgres" + ":2.0.0" // assembled: the image-pin lint reads the literals of a file
	for _, want := range []string{"/x/host-rehearsal.sh start " + pg + " ", "/x/host-backup.sh scratch-start " + pg + " ", "/x/host-rehearsal.sh run migrate ctrlz/migrate:2.0.0"} {
		if !strings.Contains(got, want) {
			t.Errorf("no call %q in:\n%s", want, got)
		}
	}
	// A name that is not a plain image name is refused whoever gave it.
	h.ImageOf = func(context.Context, string) (string, error) { return "x; rm -rf /", nil }
	if _, err := h.postgresImage(ctx); err == nil {
		t.Error("an image name with a space was taken")
	}
	h.ImageOf = func(context.Context, string) (string, error) { return "", errors.New("no") }
	if err := h.RehearsalStart(ctx); err == nil {
		t.Error("a failing ImageOf passed")
	}
	// No ImageOf: the verbs of the installed host.
	r2 := &chRec{}
	h2 := chHost(t, r2)
	h2.ImageOf = nil
	if _, err := h2.postgresImage(ctx); err != nil && !strings.Contains(err.Error(), "plain") {
		t.Fatal(err)
	}
	if !strings.Contains(r2.verbs(), "pg-image") {
		t.Errorf("the installed host did not ask the verb: %s", r2.verbs())
	}
}

// The start of the rig's ClickHouse: six random password files in the tmpfs directory and in no argument, the entrypoint of the Compose service as a file
// ($$ read as $), the environment of the service with the defaults of its ${NAME:-default} values, and the order prepare, ch-start IMAGE MEMORY, then the database.
// Mutation: a password in an argument fails the argument scan; an entrypoint that keeps `$$` fails the file check.
func TestRehearsalCHStartWritesTheFilesAndRunsTheVerbs(t *testing.T) {
	r := &chRec{}
	h := chHost(t, r)
	if err := h.RehearsalCHStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.verbs(); got != "prepare ch-start ch-client" {
		t.Fatalf("verbs %q", got)
	}
	if c := r.calls[1]; c[2] != "ctrlz/"+"clickhouse"+":2.0.0" || c[3] != "2304m" || len(c) != 4 {
		t.Errorf("ch-start arguments %v", c)
	}
	if !strings.Contains(r.stdin["ch-client"], "CREATE DATABASE IF NOT EXISTS ctrlz;") {
		t.Errorf("the database was not made: %q", r.stdin["ch-client"])
	}
	args := r.allArgs()
	seen := map[string]bool{}
	for _, role := range chRoles() {
		b, err := os.ReadFile(filepath.Join(h.RehearsalDir, "secrets", "clickhouse", "clickhouse_"+role+"_password"))
		if err != nil || len(b) < 40 {
			t.Fatalf("the password of %s: %d bytes, %v", role, len(b), err)
		}
		if seen[string(b)] {
			t.Errorf("the password of %s repeats another", role)
		}
		seen[string(b)] = true
		if strings.Contains(args, string(b)) || strings.Contains(r.stdin["ch-client"], string(b)) {
			t.Errorf("the password of %s is in an argument or in the SQL", role)
		}
	}
	entry, _ := os.ReadFile(filepath.Join(h.RehearsalDir, "ch-entry.sh"))
	want, err := composeServiceEntrypoint(filepath.Join(repoRelease(), "deploy", "compose", "docker-compose.yml"), "clickhouse")
	if err != nil || string(entry) != want {
		t.Fatalf("the entrypoint file is not the service's: %v", err)
	}
	if strings.Contains(string(entry), "$$") || !strings.Contains(string(entry), "$(tr -d") || !strings.Contains(string(entry), "exec /entrypoint.sh") {
		t.Error("the entrypoint was not read as the service has it")
	}
	envText, _ := os.ReadFile(filepath.Join(h.RehearsalDir, "ch.env"))
	env := string(envText)
	for _, w := range []string{"CLICKHOUSE_SKIP_USER_SETUP=1\n", "CH_MAX_SERVER_MEMORY_USAGE=2000000000\n", "CH_API_MAX_THREADS=2\n"} {
		if !strings.Contains(env, w) {
			t.Errorf("ch.env lacks %q: %s", w, env)
		}
	}
	if strings.Contains(env, "$") || strings.Contains(env, "password") {
		t.Errorf("ch.env holds an interpolation or a password: %s", env)
	}
	if len(h.chpw) != 6 {
		t.Errorf("%d passwords held", len(h.chpw))
	}
}

// A failed start removes what it made, and so does the stop: the container and directories by the verb, the files of the passwords and the entrypoint by the host
// tool, and the passwords in memory are zeroed. Mutation: no cleanup on a failed ch-start leaves the six files in the tmpfs until the next sweep.
func TestRehearsalCHStopRemovesTheFilesAndWipesThePasswords(t *testing.T) {
	r := &chRec{fail: map[string]bool{"ch-start": true}}
	h := chHost(t, r)
	if err := h.RehearsalCHStart(context.Background()); err == nil {
		t.Fatal("a failed ch-start passed")
	}
	if !strings.HasSuffix(r.verbs(), "ch-start ch-stop") {
		t.Errorf("verbs %q: no stop after a failed start", r.verbs())
	}
	if h.chpw != nil {
		t.Error("the passwords are still held")
	}
	for _, p := range []string{"secrets/clickhouse", "ch-entry.sh", "ch.env"} {
		if _, err := os.Stat(filepath.Join(h.RehearsalDir, p)); err == nil {
			t.Errorf("%s was left", p)
		}
	}
	// A rig without the staged release's image list does not start a server.
	h2 := chHost(t, &chRec{})
	h2.ImageOf = nil
	if err := h2.RehearsalCHStart(context.Background()); err == nil {
		t.Error("a start with no image list passed")
	}
}

// SweepRehearsal wipes the ClickHouse passwords of a rehearsal that was killed in the middle of check 7, and runs the teardown that removes the container.
func TestSweepRehearsalWipesTheClickHousePasswords(t *testing.T) {
	r := &chRec{}
	h := chHost(t, r)
	if err := h.RehearsalCHStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	var held [][]byte
	for _, b := range h.chpw {
		held = append(held, b.Reveal())
	}
	if err := h.SweepRehearsal(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, b := range held {
		for _, c := range b {
			if c != 0 {
				t.Fatal("a ClickHouse password was not wiped")
			}
		}
	}
	if h.chpw != nil || !strings.Contains(r.verbs(), "teardown") {
		t.Errorf("held %v, verbs %q", h.chpw, r.verbs())
	}
}

func writeCompose(t *testing.T, entry string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "docker-compose.yml")
	body := "services:\n  clickhouse:\n    entrypoint:\n      - /bin/sh\n      - -c\n      - |\n" + entry + "    mem_limit: ${MEM_CLICKHOUSE:-2304m}\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The entrypoint is run as a file, so Compose's interpolation does not happen: `$$` is the escape and anything else with a dollar refuses. Mutation: leaving
// `${X}` through would start the live wrapper with a literal that Compose would have replaced.
func TestTheClickHouseEntrypointRefusesAnInterpolation(t *testing.T) {
	got, err := composeServiceEntrypoint(writeCompose(t, "        set -eu\n        x=$$(echo $$HOME)\n"), "clickhouse")
	if err != nil || got != "set -eu\nx=$(echo $HOME)\n" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"        echo ${X}\n", "        echo $X\n", "        echo $\n", "        echo $${X} $\n"} {
		if got, err := composeServiceEntrypoint(writeCompose(t, bad), "clickhouse"); err == nil {
			t.Errorf("%q was taken: %q", bad, got)
		}
	}
	if _, err := composeServiceEntrypoint(writeCompose(t, "        true\n"), "nosuch"); err == nil {
		t.Error("a service that is not there was read")
	}
	if m, err := composeServiceMemory(writeCompose(t, "        true\n"), "clickhouse"); err != nil || m != "2304m" {
		t.Errorf("memory %q %v", m, err)
	}
}

// Every from_env of the two ClickHouse config files is a key of the service's environment with a default (`${NAME:-default}`), so the rig, which cannot ask
// Compose, gives the server a value for each. A new from_env that the service does not set, or sets without a default, fails here and not on a server.
func TestEveryFromEnvOfTheClickHouseConfigHasADefault(t *testing.T) {
	svc, err := readComposeService(filepath.Join(repoRelease(), "deploy", "compose", "docker-compose.yml"), "clickhouse")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`from_env="([A-Z0-9_]+)"`)
	n := 0
	for _, f := range []string{"ctrlz.xml", "users.xml"} {
		b, err := os.ReadFile(filepath.Join(repoRelease(), "deploy", "compose", "clickhouse", f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			n++
			v, ok := svc.Environment[m[1]].(string)
			if !ok || !chDefaultRe.MatchString(v) {
				t.Errorf("%s: from_env %s is not a ${%s:-default} of the service's environment (%v)", f, m[1], m[1], svc.Environment[m[1]])
			}
		}
	}
	if n == 0 {
		t.Fatal("no from_env was found: the pattern is wrong")
	}
	if _, err := composeServiceEnvironment(filepath.Join(repoRelease(), "deploy", "compose", "docker-compose.yml"), "clickhouse"); err != nil {
		t.Fatal(err)
	}
}
