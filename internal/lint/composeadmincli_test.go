package lint_test

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
)

// Least privilege of the console service (T-567, p7-admin-ops 10.10.3): every one-off ctrlz-admin of the host tool runs in `admin-cli`, and
// that service holds what a command reads and nothing more. The other Compose lints hold its rows in their tables; this one states the rule
// itself, so that a change which adds a row there to make one of them pass still fails here. The key files are not a list of this test: they
// are the domains ctrlz-admin loads at its start (app.RoleAdmin), so a new domain of the admin fails until both services mount it.

const consoleService = "admin-cli"

// adminCLIProblems judges the console service of a Compose file.
func adminCLIProblems(text string) []string {
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return []string{"docker-compose.yml: " + err.Error()}
	}
	cli, admin := doc.Services[consoleService], doc.Services["admin"]
	if cli == nil || admin == nil {
		return []string{"there is no admin-cli or no admin service"}
	}
	var out []string
	add := func(format string, args ...any) { out = append(out, "admin-cli "+fmt.Sprintf(format, args...)) }
	strs := func(v any) []string {
		var r []string
		l, _ := v.([]any)
		for _, x := range l {
			r = append(r, fmt.Sprint(x))
		}
		sort.Strings(r)
		return r
	}

	// `up` starts every service without a profile. A profile of its own, so that no --profile of another one-off starts it either.
	if p := strs(cli["profiles"]); !slices.Equal(p, []string{consoleService}) {
		add("has the profiles %v, want its own alone", p)
	}
	for name, s := range doc.Services {
		if name != consoleService && slices.Contains(strs(s["profiles"]), consoleService) {
			out = append(out, name+" has the profile of admin-cli")
		}
		deps, _ := s["depends_on"].(map[string]any)
		if _, ok := deps[consoleService]; ok || slices.Contains(strs(s["depends_on"]), consoleService) {
			out = append(out, name+" depends on admin-cli, so `up` would start it")
		}
	}
	if fmt.Sprint(cli["restart"]) != "no" {
		add("is restarted (%v): a one-off ends once", cli["restart"])
	}
	for _, key := range []string{"volumes", "volumes_from", "ports", "cap_add", "devices", "tmpfs", "network_mode", "user", "privileged", "group_add", "env_file", "entrypoint"} {
		if _, ok := cli[key]; ok {
			add("has %s: a command reads no host file and needs no more than the image has", key)
		}
	}
	if n := strs(cli["networks"]); !slices.Equal(n, []string{"backend", "vk_admin"}) {
		add("is on %v, want backend (Postgres) and vk_admin (its Valkey) alone", n)
	}
	if fmt.Sprint(cli["image"]) != fmt.Sprint(admin["image"]) {
		add("runs %v and admin runs %v", cli["image"], admin["image"])
	}

	want := []string{"pg_admin_password", "valkey_password_admin"}
	for _, d := range app.RoleAdmin.KeyDomains() {
		want = append(want, "kek_"+d)
	}
	sort.Strings(want)
	secrets := strs(cli["secrets"])
	if !slices.Equal(secrets, want) {
		add("mounts %v, want what every ctrlz-admin command loads: %v", secrets, want)
	}
	// The same login and the same directory of key files as the served admin: a twin that said something else would be another role.
	env, _ := cli["environment"].(map[string]any)
	adminEnv, _ := admin["environment"].(map[string]any)
	// The variables of every Go service (x-go-env), the two logins and the heap limit. admin's others name directories and public
	// halves, which would bring a mount or a secret with them.
	read := []string{"CTRLZ_DB_HOST", "CTRLZ_DB_PORT", "CTRLZ_DB_NAME", "CTRLZ_DB_SSLMODE", "CTRLZ_ENV", "CTRLZ_KEK_DIR", "GODEBUG",
		"CTRLZ_DB_PASSWORD_FILE", "CTRLZ_VALKEY_ADDR", "CTRLZ_VALKEY_USER", "CTRLZ_VALKEY_PASSWORD_FILE", "GOMEMLIMIT"}
	for k, v := range env {
		if !slices.Contains(read, k) {
			add("sets %s, which no command reads", k)
		}
		if fmt.Sprint(adminEnv[k]) != fmt.Sprint(v) {
			add("sets %s unlike admin", k)
		}
		if name, ok := strings.CutPrefix(fmt.Sprint(v), "/run/secrets/"); ok && !slices.Contains(secrets, name) {
			add("reads %v through %s and does not mount it", v, k)
		}
	}
	for _, k := range []string{"CTRLZ_DB_HOST", "CTRLZ_DB_PASSWORD_FILE", "CTRLZ_KEK_DIR", "CTRLZ_ENV", "CTRLZ_VALKEY_ADDR", "CTRLZ_VALKEY_USER", "CTRLZ_VALKEY_PASSWORD_FILE"} {
		if _, ok := env[k]; !ok {
			add("lacks %s, which ctrlz-admin reads", k)
		}
	}
	sort.Strings(out)
	return out
}

func TestComposeAdminCLIHasOnlyWhatACommandReads(t *testing.T) {
	for _, p := range adminCLIProblems(realComposeText(t)) {
		t.Error(p)
	}
}

// Each plant is one way the service could get more than a command reads, or be started by `up`.
func TestComposeAdminCLILintCanFail(t *testing.T) {
	text := strings.ReplaceAll(realComposeText(t), "\r\n", "\n")
	start := strings.Index(text, "\n  admin-cli:\n")
	if start < 0 {
		t.Fatal("no admin-cli service")
	}
	end := start + strings.Index(text[start:], "networks: [backend, vk_admin]\n")
	if end < start {
		t.Fatal("no networks line of admin-cli")
	}
	block := text[start : end+len("networks: [backend, vk_admin]\n")]
	for name, c := range map[string]struct{ old, new, want string }{
		"no profile":            {"    profiles: [admin-cli]\n", "", "profiles"},
		"the profile of tools":  {"profiles: [admin-cli]", "profiles: [tools]", "profiles"},
		"restarted":             {"    restart: \"no\"\n", "", "is restarted"},
		"the inbox":             {"    restart: \"no\"\n", "    restart: \"no\"\n    volumes:\n      - /srv/ctrlz/inbox:/srv/ctrlz/inbox\n", "volumes"},
		"the network app":       {"networks: [backend, vk_admin]", "networks: [app, backend, vk_admin]", "is on"},
		"a public half":         {"kek_invite_sign]", "kek_invite_sign, acme_key_pub]", "mounts"},
		"a key file left out":   {"kek_sms_cred, ", "", "mounts"},
		"a login of another":    {"CTRLZ_VALKEY_USER: admin", "CTRLZ_VALKEY_USER: api", "unlike admin"},
		"a file not mounted":    {"/run/secrets/pg_admin_password", "/run/secrets/pg_worker_password", "does not mount it"},
		"a variable of its own": {"      CTRLZ_DB_PASSWORD_FILE:", "      CTRLZ_INBOX_DIR: /srv/ctrlz/inbox\n      CTRLZ_DB_PASSWORD_FILE:", "no command reads"},
	} {
		if strings.Count(block, c.old) != 1 {
			t.Errorf("%s: the plant finds %q %d times in the block", name, c.old, strings.Count(block, c.old))
			continue
		}
		got := adminCLIProblems(text[:start] + strings.Replace(block, c.old, c.new, 1) + text[start+len(block):])
		if !strings.Contains(strings.Join(got, "\n"), c.want) {
			t.Errorf("%s: problems %q, want one with %q", name, got, c.want)
		}
	}
}

// oneOffStart is where a line of host-compose.sh starts a one-off container; what follows are the options and the service.
var oneOffStart = regexp.MustCompile(`(?:^|\s)(?:run_oneoff|docker compose\s.*\srun)\s+(.*)$`)

// oneOffServices counts the one-off containers of the script by the service they run in, whatever the command after it is.
func oneOffServices(script string) map[string]int {
	out := map[string]int{}
	for _, l := range strings.Split(strings.ReplaceAll(script, "\\\n", " "), "\n") {
		m := oneOffStart.FindStringSubmatch(l)
		if m == nil || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		words := strings.Fields(m[1])
		for i := 0; i < len(words); i++ {
			switch w := words[i]; {
			case w == "-v" || w == "--volume" || w == "--name" || w == "-e" || w == "--env" || w == "-u" || w == "--user" || w == "--entrypoint":
				i++ // its value
			case strings.HasPrefix(w, "-"):
			default:
				out[w]++
				i = len(words)
			}
		}
	}
	return out
}

// Every one-off of the script runs in admin-cli, or in rekey for the key tool of the user zone; only the verbs that exec in a running
// container name admin. A new verb that copies an old line would otherwise go back to a one-off of `admin`, with its inbox, bundles and
// `app` network, and so would one that runs another binary of the image there.
// Mutation caught: any one `run_oneoff` or `compose run` line of the script naming admin again.
func TestHostComposeRunsEveryConsoleOneOffInTheConsoleService(t *testing.T) {
	// admin-otp, unlock, three of sms, rekey, declare-lost, key counts and admin-oneoff; three of the key tool; and the one line of
	// run_oneoff itself, which passes on what it was called with. Fewer means the pattern stopped seeing them.
	want := map[string]int{consoleService: 9, "rekey": 3, `"$@"`: 1}
	real := hostCompose(t)
	if got := oneOffServices(real); !maps.Equal(got, want) {
		t.Errorf("one-off containers by service: %v, want %v", got, want)
	}
	for name, line := range map[string]string{
		"another binary of the image": "    run_oneoff admin rekey user_totp",
		"over two lines":              "    run_oneoff -v \"$tmp:/out\" \\\n      admin ctrlz-admin unlock",
		"compose itself":              "    exec docker compose -f docker-compose.yml --env-file \"$envfile\" run --rm -T admin ctrlz-admin unlock",
	} {
		if got := oneOffServices(real + "\n" + line + "\n"); got["admin"] != 1 {
			t.Errorf("%s: a one-off of admin is not seen: %v", name, got)
		}
	}
}
