package restore

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func newRehearsalHost(t *testing.T) (*RealHost, *scriptRunner) {
	t.Helper()
	h, r := newHost(t)
	h.PGData += RehearsalSuffix
	h.Container = RehearsalContainer
	h.RehearsalScript = "/x/host-rehearsal.sh"
	h.RehearsalDir = t.TempDir()
	// The one-off reads which kek files its Compose service lists from the release tree; the repository is that tree here.
	h.Secrets.ReleaseDir = func() string { return filepath.Join("..", "..", "..") }
	for _, d := range []string{"pw", "secrets"} {
		if err := os.MkdirAll(filepath.Join(h.RehearsalDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h, r
}

// TestRehearsalStartWritesTheFilesAndRunsTheVerbsInOrder: the passwords are files of the run, pg_hba.conf admits the two roles by scram and rejects the rest,
// and the verbs run in the order prepare, start, setpw, repair. Mutation: a pg_hba without the reject line fails the file check.
func TestRehearsalStartWritesTheFilesAndRunsTheVerbsInOrder(t *testing.T) {
	h, r := newRehearsalHost(t)
	if err := h.RehearsalStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"prepare", "pg-image", "start", "setpw", "repair"}
	if strings.Join(r.verbs, ",") != strings.Join(want, ",") {
		t.Fatalf("verbs %v", r.verbs)
	}
	hba, _ := os.ReadFile(filepath.Join(h.RehearsalDir, "pg_hba.conf"))
	for _, w := range []string{"ctrlz_migrator scram-sha-256", "ctrlz_compiler scram-sha-256", "local all all reject", "postgres peer"} {
		if !strings.Contains(string(hba), w) {
			t.Errorf("pg_hba.conf lacks %q", w)
		}
	}
	m, _ := os.ReadFile(filepath.Join(h.RehearsalDir, "pw", "migrator"))
	c, _ := os.ReadFile(filepath.Join(h.RehearsalDir, "pw", "compiler"))
	if len(m) < 40 || len(c) < 40 || string(m) == string(c) {
		t.Errorf("the passwords are not random values of the run: %d, %d bytes", len(m), len(c))
	}
}

// TestRehearsalRunWritesOnlyWhatTheServiceNames: the migrate one-off gets the migrator password, the worker one-off the two passwords it reads and the kek_
// files of the object, never kek_root, and the settings files hold no password.
func TestRehearsalRunWritesOnlyWhatTheServiceNames(t *testing.T) {
	h, r := newRehearsalHost(t)
	if err := h.RehearsalStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{"kek_sms_cred": []byte(keyText("sms_cred", 1)), "kek_root": []byte("ROOT"), "stray": []byte("x")}
	for _, k := range []string{"migrate", "worker"} {
		if err := h.RehearsalRun(context.Background(), k, keys); err != nil {
			t.Fatal(err)
		}
	}
	got := strings.Join(h.RehearsalFiles(), " ")
	for _, w := range []string{"secrets/migrate/pg_migrator_password", "secrets/worker/pg_worker_password", "secrets/worker/pg_compiler_password", "secrets/worker/kek_sms_cred", "migrate.env", "worker.env"} {
		if !strings.Contains(got, w) {
			t.Errorf("%s was not written (%s)", w, got)
		}
	}
	for _, bad := range []string{"kek_root", "stray"} {
		if strings.Contains(got, bad) {
			t.Errorf("%s was written for the one-off", bad)
		}
	}
	for _, kind := range []string{"migrate", "worker"} {
		settings, _ := os.ReadFile(filepath.Join(h.RehearsalDir, kind+".env"))
		for _, pw := range h.rpw {
			if strings.Contains(string(settings), string(pw.Reveal())) {
				t.Errorf("the %s settings file holds a password", kind)
			}
		}
	}
	if !r.did("image") || !r.did("run") {
		t.Errorf("verbs %v", r.verbs)
	}
	if err := h.RehearsalRun(context.Background(), "evil", nil); err == nil {
		t.Error("an unknown one-off ran")
	}
}

// TestSweepRehearsalWipesThePasswordsAndTearsDown: the passwords are zeroed in memory and the teardown verb runs even when another verb fails.
func TestSweepRehearsalWipesThePasswordsAndTearsDown(t *testing.T) {
	h, r := newRehearsalHost(t)
	if err := h.RehearsalStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	held := h.rpw["migrator"]
	r.fail = map[string]bool{"scratch-stop": true}
	if err := h.SweepRehearsal(context.Background()); err == nil {
		t.Error("a failed scratch-stop was not reported")
	}
	if !r.did("teardown") || !r.did("recover-stop") || !r.did("feed-remove") {
		t.Errorf("verbs %v", r.verbs)
	}
	for _, b := range held.Reveal() {
		if b != 0 {
			t.Fatal("a password was not wiped")
		}
	}
	if h.rpw != nil {
		t.Error("the passwords are still held")
	}
}

// TestSweepRehearsalOnTheLiveHostTargetsTheRehearsalDirectory: the live host is turned into the rehearsal's, so the live data directory is never removed.
func TestSweepRehearsalOnTheLiveHostTargetsTheRehearsalDirectory(t *testing.T) {
	h, _ := newHost(t)
	live, rehearsal := h.PGData, h.ForRehearsal().PGData
	if err := os.MkdirAll(rehearsal, 0o755); err != nil {
		t.Fatal(err)
	}
	h.RehearsalScript = "/x/host-rehearsal.sh"
	if err := h.SweepRehearsal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatal("the live data directory was removed")
	}
	if _, err := os.Stat(rehearsal); err == nil {
		t.Fatal("the rehearsal data directory was left")
	}
}

// TestRehearsalOneOffsMatchTheComposeServices holds what the rig writes for a one-off to what the Compose service of the release names: every variable of the
// settings file is one the service sets, every `_FILE` variable points at a secret file that the rig wrote and that the service lists, and no file is written that
// the service does not list. A Compose change to migrate or worker that the rig does not follow fails here, and not on a server (p7-admin-ops 9.13 item 17).
func TestRehearsalOneOffsMatchTheComposeServices(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Skip("the Compose file is not beside this package")
	}
	var doc struct {
		Services map[string]struct {
			Environment map[string]any `yaml:"environment"`
			Secrets     []string       `yaml:"secrets"`
			Command     []string       `yaml:"command"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	h, _ := newRehearsalHost(t)
	if err := h.RehearsalStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{"kek_sms_cred": []byte("x"), "kek_otp_delivery": []byte("x")}
	for _, kind := range []string{"migrate", "worker"} {
		svc, ok := doc.Services[kind]
		if !ok {
			t.Fatalf("the Compose file has no service %s", kind)
		}
		if err := h.RehearsalRun(context.Background(), kind, keys); err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{}
		for _, s := range svc.Secrets {
			listed[s] = true
		}
		written := map[string]bool{}
		for _, f := range h.RehearsalFiles() {
			if n, ok := strings.CutPrefix(f, "secrets/"+kind+"/"); ok {
				written[n] = true
				if !listed[n] {
					t.Errorf("%s: the rig writes %s, which the service does not list", kind, n)
				}
			}
		}
		settings, _ := os.ReadFile(filepath.Join(h.RehearsalDir, kind+".env"))
		for _, ln := range strings.Split(strings.TrimSpace(string(settings)), "\n") {
			k, v, _ := strings.Cut(ln, "=")
			if _, ok := svc.Environment[k]; !ok {
				t.Errorf("%s: the rig sets %s, which the service does not", kind, k)
			}
			if strings.HasSuffix(k, "_FILE") {
				name, ok := strings.CutPrefix(v, "/run/secrets/")
				if !ok || !written[name] || !listed[name] {
					t.Errorf("%s: %s points at %s, which the rig does not write or the service does not list", kind, k, v)
				}
			}
		}
		if len(svc.Command) == 0 || svc.Command[0] != kind {
			t.Errorf("%s: the service's command is %v, and the script runs `%s`", kind, svc.Command, kind)
		}
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "host-rehearsal.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `"$2" migrate`) || !strings.Contains(string(script), `"$2" worker --restart-once`) {
		t.Error("the script does not run `migrate` and `worker --restart-once`")
	}
}

// TestRehearsalWorkerGetsOnlyTheKekFilesItsServiceLists (R3-4): every domain's key file is offered, and only kek_sms_cred and kek_otp_delivery, the two the Compose
// worker lists, are written. Mutation: filtering by kekOK alone writes kek_user_totp and the others into a container that needs none of them.
func TestRehearsalWorkerGetsOnlyTheKekFilesItsServiceLists(t *testing.T) {
	h, _ := newRehearsalHost(t)
	if err := h.RehearsalStart(context.Background()); err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{}
	for _, d := range []string{"sms_cred", "otp_delivery", "user_totp", "admin_totp", "doh_token"} {
		keys["kek_"+d] = []byte(keyText(d, 1))
	}
	if err := h.RehearsalRun(context.Background(), "worker", keys); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range h.RehearsalFiles() {
		if n, ok := strings.CutPrefix(f, "secrets/worker/kek_"); ok {
			got = append(got, n)
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "otp_delivery,sms_cred" {
		t.Fatalf("kek files written for the worker: %v", got)
	}
}
