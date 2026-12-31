// The memory budget of p6-ops 9.11 (T-570): what the Compose file and a profile may hold at once on the smallest host that takes the
// profile. The numbers come from the files themselves, so a service added tomorrow, or a limit raised, is counted without anyone
// remembering this test.
package lint_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

type budgetService struct {
	Image       string            `yaml:"image"`
	Restart     string            `yaml:"restart"`
	Profiles    []string          `yaml:"profiles"`
	MemLimit    string            `yaml:"mem_limit"`
	Environment map[string]string `yaml:"environment"`
}

var budgetVar = regexp.MustCompile(`^\$\{([A-Za-z0-9_]+):-([^}]*)\}$`)

// composeValue is what Compose makes of one `${NAME:-default}` or literal value with this environment.
func composeValue(raw string, env map[string]string) string {
	m := budgetVar.FindStringSubmatch(raw)
	if m == nil {
		return raw
	}
	if v := env[m[1]]; v != "" {
		return v
	}
	return m[2]
}

func budgetServices(t *testing.T, text string) map[string]budgetService {
	t.Helper()
	var c struct {
		Services map[string]budgetService `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		t.Fatalf("docker-compose.yml: %v", err)
	}
	return c.Services
}

// standardCeilingsMiB is what the profile standard adds up to with its one-shot containers. It is more than a host of 12 GiB has
// beside the kernel: the profile was sized for the 24 GB servers of the plan before this budget existed, and its limits are not
// reduced here. The number is a ratchet: a limit of standard may not grow past it.
const standardCeilingsMiB = 17792

// budgetProblems adds up the memory limits at each moment the host tool makes (scripts/host-compose.sh `up` starts the stack with
// migrate-analytics held back and starts it after), against the floor of the profile less the share of the host itself.
func budgetProblems(t *testing.T, text, profile string, env map[string]string, floorMiB int) []string {
	t.Helper()
	// When each container that does not stay up runs. One that is not listed fails the test: its moment has to be thought about.
	moment := map[string]string{
		"caddy-init":        "up",    // before caddy
		"migrate":           "up",    // the services that need the schema wait for it
		"migrate-analytics": "after", // host-compose.sh up starts it once the stack is up
		"rekey":             "operator",
		"domain-apply":      "operator",
		"admin-cli":         "operator", // every console command of host-compose.sh
	}
	var out []string
	long, up, after, operator := 0, 0, 0, 0
	services := budgetServices(t, text)
	names := make([]string, 0, len(services))
	for n := range services {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		s := services[n]
		size := composeValue(s.MemLimit, env)
		if size == "" {
			out = append(out, n+" has no mem_limit: nothing bounds it")
			continue
		}
		m := mib(t, size)
		if s.Restart == "unless-stopped" && len(s.Profiles) == 0 {
			long += m
			// A console command typed by hand may still be `compose run --rm admin`, the form of a release before admin-cli: a second admin.
			if n == "admin" {
				operator = max(operator, m)
			}
			continue
		}
		switch moment[n] {
		case "up":
			up += m
		case "after":
			after += m
		case "operator":
			operator = max(operator, m)
		default:
			out = append(out, n+" is a one-shot with no moment in this test: say when it runs")
		}
	}
	worst := max(long+up, long+after+operator)
	allowed := floorMiB - hostcheck.HostShareMiB
	if profile == hostcheck.ProfileStandard {
		if worst > standardCeilingsMiB {
			out = append(out, fmt.Sprintf("%s: the limits add up to %d MiB, over the ratchet of %d", profile, worst, standardCeilingsMiB))
		}
		if worst <= allowed {
			out = append(out, fmt.Sprintf("%s: the limits add up to %d MiB and fit %d now: remove the exception of this test", profile, worst, allowed))
		}
		return out
	}
	if worst > allowed {
		out = append(out, fmt.Sprintf("%s: %d MiB of limits at once, over the %d MiB that a host of %d MiB has beside the %d of the kernel and the daemons",
			profile, worst, allowed, floorMiB, hostcheck.HostShareMiB))
	}
	return out
}

func profileFloorsMiB() map[string]int {
	return map[string]int{
		hostcheck.ProfileMini:     int(hostcheck.MiniMinMemKiB >> 10),
		hostcheck.ProfileSmall:    int(int64(hostcheck.MinMemKiB) >> 10),
		hostcheck.ProfileStandard: int(int64(hostcheck.StandardMinMemKiB) >> 10),
	}
}

func readProfiles(t *testing.T) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}
	for _, p := range hostcheck.Profiles() {
		out[p] = readEnv(t, filepath.Join(repoRoot(t), "deploy", "compose", "profiles", p+".env"))
		if out[p]["CTRLZ_PROFILE"] != p {
			t.Errorf("%s.env says CTRLZ_PROFILE=%q: an install could not tell which profile a host keeps", p, out[p]["CTRLZ_PROFILE"])
		}
	}
	return out
}

// On the smallest host of each profile no moment holds more memory limits than the host has beside its kernel and daemons.
//
// Mutations: a limit of mini or small raised; HostShareMiB raised past the slack; a long-running service or a one-shot added to
// the Compose file; a mem_limit removed; budgetProblems counting only the services that stay up.
func TestEveryProfileFitsItsBudget(t *testing.T) {
	good := realComposeText(t)
	envs, floors := readProfiles(t), profileFloorsMiB()
	for p, env := range envs {
		if problems := budgetProblems(t, good, p, env, floors[p]); len(problems) != 0 {
			t.Errorf("%s", strings.Join(problems, "\n"))
		}
	}
	// The check can fail. mini is full to the last MiB, so one more small container is over.
	add := func(body string) string {
		out := strings.Replace(good, "\nservices:\n", "\nservices:\n  added:\n"+body, 1)
		if out == good {
			t.Fatal("docker-compose.yml has no services line to add to")
		}
		return out
	}
	mini := envs[hostcheck.ProfileMini]
	grown := map[string]string{}
	for k, v := range mini {
		grown[k] = v
	}
	grown["MEM_API"] = "257m"
	for name, c := range map[string]struct {
		text string
		env  map[string]string
		want string
	}{
		"a new service that stays up": {add("    restart: unless-stopped\n    mem_limit: 16m\n"), mini, "MiB of limits at once"},
		"a new one-shot":              {add("    restart: \"no\"\n    mem_limit: 16m\n"), mini, "added is a one-shot with no moment"},
		"a service with no limit":     {add("    restart: unless-stopped\n"), mini, "added has no mem_limit"},
		"a limit raised by one MiB":   {good, grown, "MiB of limits at once"},
	} {
		got := strings.Join(budgetProblems(t, c.text, hostcheck.ProfileMini, c.env, floors[hostcheck.ProfileMini]), "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: want a problem containing %q, got %q", name, c.want, got)
		}
	}
}

// The recovery of `restore full` runs with the stack stopped: the recovery container, the 2 GiB tmpfs of its WAL feed and the host
// itself are what holds memory then, and they fit the smallest host.
//
// Mutations: recover-start without --memory or with 3g; the feed grown past what mini leaves.
func TestTheRecoveryContainerFitsBesideItsFeed(t *testing.T) {
	script := scriptText(t, "host-backup.sh")
	start := regexp.MustCompile(`--name ctrlz-restore [^\n]*\\\n\s+--memory ([0-9]+[mg]) `).FindStringSubmatch(script)
	feed := regexp.MustCompile(`mount -t tmpfs -o size=([0-9]+[mg]),[^\n]* "\$feed"`).FindStringSubmatch(script)
	if start == nil || feed == nil {
		t.Fatalf("host-backup.sh: the memory of recover-start (%v) or the size of the feed (%v) is not where this test reads it", start, feed)
	}
	floor := profileFloorsMiB()[hostcheck.ProfileMini]
	if sum := mib(t, start[1]) + mib(t, feed[1]) + hostcheck.HostShareMiB; sum > floor {
		t.Errorf("the recovery container, the feed and the host take %d MiB of the %d of the smallest host", sum, floor)
	}
}

// Every container that the host tool starts outside Compose has a limit: without one, a scratch database or a compile of the
// rehearsal could take the memory of the live stack beside it.
//
// Mutations: --memory removed from a docker run of host-backup.sh or host-rehearsal.sh, or a new one added without it.
func TestEverySideContainerHasAMemoryLimit(t *testing.T) {
	for script, runs := range map[string]int{"host-backup.sh": 2, "host-rehearsal.sh": 4} {
		joined := strings.ReplaceAll(scriptText(t, script), "\\\n", " ")
		seen := 0
		for _, ln := range strings.Split(joined, "\n") {
			if strings.HasPrefix(strings.TrimSpace(ln), "#") || !strings.Contains(ln, "docker run ") {
				continue
			}
			seen++
			if !strings.Contains(ln, " --memory ") {
				t.Errorf("%s: a container without a memory limit: %.90s", script, strings.TrimSpace(ln))
			}
		}
		if seen != runs {
			t.Errorf("%s: %d docker run lines, this test knows %d: look at the new one", script, seen, runs)
		}
	}
}

// What a profile does not set, because it is the host's own or the same on every host.
var notOfAProfile = []string{
	"CTRLZ_IMAGE", "CTRLZ_WEB_PANEL_IMAGE", "CTRLZ_WEB_ADMIN_IMAGE", "CTRLZ_ENV", "CTRLZ_PANEL_HOST", "CTRLZ_ADMIN_HOST", "CTRLZ_DDNS_RESOLVER",
	"CTRLZ_VERIFY_ORIGIN", "CTRLZ_HUB_HOST", "CTRLZ_HTTP_PORT", "CTRLZ_HTTPS_PORT", "CTRLZ_WORKER_DNS1", "CTRLZ_WORKER_DNS2", "CTRLZ_WORKER_DNS3",
	"CTRLZ_SECRETS_DIR", "CTRLZ_ENV_FILE", "CTRLZ_RELEASE_MIRROR", "CTRLZ_ENV_FORMAT_3", "CLAIM_HOST", "D82_ACK_TENANTS",
	// The same on every host: the default of the Compose file.
	"CTRLZ_ADMIN_ARGON2_BUDGET_MIB", "CTRLZ_PG_WATCHDOG_INTERVAL", "CTRLZ_PG_WATCHDOG_MAX_BLOCK", "CTRLZ_PG_WATCHDOG_MAX_HOLD", "CTRLZ_PG_WATCHDOG_MAX_TX",
}

// profileVariableProblems holds the profiles and the Compose file to each other: a variable a profile sets that the file does not
// read changes nothing and reads as if it did, and a variable the file reads that a profile leaves out runs that host with the
// default, which is the number of another size of host.
func profileVariableProblems(used map[string]bool, profiles map[string]map[string]string) []string {
	var out []string
	for p, env := range profiles {
		for k := range env {
			if !used[k] {
				out = append(out, p+".env sets "+k+", which the Compose file does not read")
			}
		}
		for k := range used {
			if _, ok := env[k]; !ok && !slices.Contains(notOfAProfile, k) {
				out = append(out, p+".env does not set "+k+", which the Compose file reads")
			}
		}
	}
	slices.Sort(out)
	return out
}

// Mutations: a line of mini.env removed or misspelt; a `${NEW_SIZE:-...}` added to the Compose file without the profiles.
func TestEveryProfileVariableIsReadAndEveryReadSizeIsSet(t *testing.T) {
	_, used := composeHostVarProblems(realComposeText(t), composeHostVariables)
	profiles := readProfiles(t)
	if p := profileVariableProblems(used, profiles); len(p) != 0 {
		t.Errorf("%s", strings.Join(p, "\n"))
	}
	for name, c := range map[string]struct {
		used map[string]bool
		env  map[string]string
		want string
	}{
		"a variable nobody reads": {map[string]bool{"MEM_A": true}, map[string]string{"MEM_A": "1m", "MEM_B": "1m"}, "x.env sets MEM_B"},
		"a variable left out":     {map[string]bool{"MEM_A": true, "CTRLZ_IMAGE": true}, map[string]string{}, "x.env does not set MEM_A"},
	} {
		got := profileVariableProblems(c.used, map[string]map[string]string{"x": c.env})
		if len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The Go soft limit of each role stays under its container's, by every profile and by the defaults of the Compose file, so that
// the collector works harder before the kernel kills the process.
//
// Mutations: GOMEMLIMIT of a profile raised to its MEM_; a MEM_ lowered under it; the line removed from a service.
func TestEveryGoLimitStaysUnderItsContainer(t *testing.T) {
	services := budgetServices(t, realComposeText(t))
	envs := readProfiles(t)
	envs["the defaults of the Compose file"] = map[string]string{}
	for name, env := range envs {
		for _, role := range []string{"api", "admin", "worker", "hub"} {
			s := services[role]
			soft, found := strings.CutSuffix(composeValue(s.Environment["GOMEMLIMIT"], env), "MiB")
			n, err := strconv.Atoi(soft)
			if !found || err != nil {
				t.Errorf("%s: %s has no GOMEMLIMIT in MiB: %q", name, role, s.Environment["GOMEMLIMIT"])
				continue
			}
			if limit := mib(t, composeValue(s.MemLimit, env)); n >= limit {
				t.Errorf("%s: GOMEMLIMIT of %s is %d MiB under a container of %d MiB", name, role, n, limit)
			}
		}
	}
}

// PostgreSQL of each profile, computed from its settings: shared memory, one backend of about 6 MiB for each connection the pools
// and the one-offs can open, 16 sorts at once of two work_mem each (hash_mem_multiplier), and the 3 autovacuum workers. The
// constants are estimates and nothing here is a measurement.
//
// Mutations: shared_buffers, work_mem or maintenance_work_mem raised past the container; MEM_POSTGRES lowered.
func TestEveryProfileHoldsPostgres(t *testing.T) {
	const otherShared, backend, sorts, autovacuum = 32, 6, 16, 3
	pg := func(v string) int {
		t.Helper()
		if n, ok := strings.CutSuffix(v, "GB"); ok {
			return atoi(t, n) * 1024
		}
		n, ok := strings.CutSuffix(v, "MB")
		if !ok {
			t.Fatalf("not a size of PostgreSQL: %q", v)
		}
		return atoi(t, n)
	}
	for name, env := range readProfiles(t) {
		backends := 0
		for _, k := range []string{"CTRLZ_API_DB_MAX_CONNS", "CTRLZ_ADMIN_DB_MAX_CONNS", "CTRLZ_WORKER_DB_MAX_CONNS", "CTRLZ_HUB_DB_MAX_CONNS",
			"CTRLZ_PG_CONN_COMPILER", "CTRLZ_PG_CONN_MIGRATOR"} {
			backends += atoi(t, env[k])
		}
		need := pg(env["PG_SHARED_BUFFERS"]) + otherShared + backends*backend + sorts*2*pg(env["PG_WORK_MEM"]) + autovacuum*pg(env["PG_MAINTENANCE_WORK_MEM"])
		if limit := mib(t, env["MEM_POSTGRES"]); need > limit {
			t.Errorf("%s: PostgreSQL is computed at %d MiB in a container of %d", name, need, limit)
		}
		if backends > atoi(t, env["PG_MAX_CONNECTIONS"]) {
			t.Errorf("%s: %d connections can be opened and max_connections is %s", name, backends, env["PG_MAX_CONNECTIONS"])
		}
	}
}

// scriptText is one file of scripts/, with the line ends of the repository.
func scriptText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("not a number: %q", s)
	}
	return n
}
