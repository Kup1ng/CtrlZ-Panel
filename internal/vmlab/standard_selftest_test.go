package vmlab

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The judge of `standard` proved on made-up logs, and the pieces of steps-standard.sh run with stand-ins. The real proof of
// what Docker and the kernel say is a run of the scenario on the lab.

// writeStandardLab writes the log directory of a run of `standard` that behaved.
func writeStandardLab(t *testing.T) string {
	t.Helper()
	s := scenarios[scenarioStandard]
	dir := writeScenarioLab(t, s)
	put := func(rel, text string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	editFile(t, dir, fileMeta, "", "WEB=real\n")
	st, err := loadStandardStack()
	if err != nil {
		t.Fatal(err)
	}

	var containers, mounts strings.Builder
	limit := func(svc string) int64 {
		n, err := st.limit(svc)
		if err != nil {
			t.Fatalf("%s: %v", svc, err)
		}
		return n
	}
	for _, svc := range sortedKeys(runUID) {
		fmt.Fprintf(&containers, "%s\tFalse\t%d\trunning\t%s\tfalse\n", svc, limit(svc), runUID[svc])
		for _, b := range st.binds(svc) {
			owner := "0"
			if b.RW {
				owner = runUID[svc]
			}
			fmt.Fprintf(&mounts, "%s\t%s\t%s\t%v\t%s\t%s\t755\tdirectory\n", svc, b.Dst, b.Dst, b.RW, owner, owner)
		}
	}
	for _, svc := range []string{"caddy-init", "migrate", "migrate-analytics"} {
		fmt.Fprintf(&containers, "%s\tFalse\t%d\texited\t-\tfalse\n", svc, limit(svc))
	}
	mounts.WriteString("postgres\t/run/secrets/pg_superuser_password\t/srv/ctrlz/secrets/pg_superuser_password\tfalse\t0\t0\t444\tregular file\n")
	put(fileContainers, containers.String())
	put(fileMounts, mounts.String())

	put(fileInstall, "panel\t0\n")
	put(fileStandardFacts, "install\thealthy\t1\nhost\tmemtotal-kib\t12800000\nhost\tprofile\tstandard\noom\tcontrol-rc\t137\n")
	put(fileWays, "repeat\trc\t0\nrepeat\thealthy\t1\nrepeat\tservices-before\t11\nrepeat\tservices-after\t11\n"+
		"repeat\trecreated\t-\nrepeat\trestarted\t-\nrepeat\tadmin-exists\t1\n")
	put(fileOOM, "before-reboot\t900\t0\nafter-reboot\t800\t0\ncontrol\t830\t4\n")
	put(fileReboot, "panel\taaaa\tbbbb\t45\t1\n")
	var doctor strings.Builder
	for i := range 9 {
		fmt.Fprintf(&doctor, "OK    row %d\n", i)
	}
	put(fileDoctorRC, "0\n")
	put(fileDoctorOut, doctor.String())
	put(fileDoctorRebootRC, "0\n")
	put(fileDoctorRebootOut, doctor.String())
	return dir
}

func judgeStandardDir(dir string) string {
	return strings.Join(judgeScenario(dir, scenarioStandard, []string{"a-secret-of-the-run"}), "\n")
}

// Each clause of the judge is broken alone. The memory numbers are written out, so that a parser of the profile that read
// another value than standard.env's would not match them.
func TestStandardJudgeRefusesEachBreak(t *testing.T) {
	if got := judgeStandardDir(writeStandardLab(t)); got != "" {
		t.Fatalf("a run that behaved was refused:\n%s", got)
	}
	inWindow := float64(demoStart + 405)
	for _, tc := range []struct {
		name string
		mut  mutation
		want string
	}{
		{"postgres on the small profile's limit", mutation{fileContainers, "postgres\tFalse\t4294967296", "postgres\tFalse\t1610612736"}, "postgres has a memory limit of 1610612736"},
		{"clickhouse with no limit", mutation{fileContainers, "clickhouse\tFalse\t8589934592", "clickhouse\tFalse\t0"}, "clickhouse has a memory limit of 0"},
		{"a one-shot with no limit", mutation{fileContainers, "migrate\tFalse\t134217728", "migrate\tFalse\t0"}, "migrate has a memory limit"},
		{"a service that is not there", mutation{fileContainers, "clickhouse\tFalse\t8589934592\trunning\t101\tfalse\n", ""}, "clickhouse has 0 running containers"},
		{"a service that ended", mutation{fileContainers, "api\tFalse\t536870912\trunning\t65532", "api\tFalse\t536870912\texited\t-"}, "api has 0 running containers"},
		{"a service running as root", mutation{fileContainers, "api\tFalse\t536870912\trunning\t65532", "api\tFalse\t536870912\trunning\t0"}, "api runs as uid 0"},
		{"a container killed for memory", mutation{fileContainers, "worker\tFalse\t1610612736\trunning\t65532\tfalse", "worker\tFalse\t1610612736\trunning\t65532\ttrue"}, `worker: OOMKilled is "true"`},
		{"a container of nothing", mutation{fileContainers, "", "ghost\tFalse\t1\trunning\t0\tfalse\n"}, `a container of "ghost"`},
		{"a one-off left running", mutation{fileContainers, "", "admin-cli\tTrue\t268435456\trunning\t65532\tfalse\n"}, "is not one of the long-running services"},
		{"a directory the worker writes owned by root", mutation{fileMounts, "worker\t/srv/ctrlz/bundles\t/srv/ctrlz/bundles\ttrue\t65532", "worker\t/srv/ctrlz/bundles\t/srv/ctrlz/bundles\ttrue\t0"}, "does not own with write access"},
		{"a read-only mount others can write", mutation{fileMounts, "admin\t/etc/ctrlz/trust\t/etc/ctrlz/trust\tfalse\t0\t0\t755", "admin\t/etc/ctrlz/trust\t/etc/ctrlz/trust\tfalse\t0\t0\t775"}, "can be written by others"},
		{"a read-only mount closed to its reader", mutation{fileMounts, "admin\t/etc/ctrlz/trust\t/etc/ctrlz/trust\tfalse\t0\t0\t755", "admin\t/etc/ctrlz/trust\t/etc/ctrlz/trust\tfalse\t0\t0\t750"}, "cannot be read by uid 65532"},
		{"a secret closed to its reader", mutation{fileMounts, "\tfalse\t0\t0\t444\t", "\tfalse\t0\t0\t400\t"}, "cannot be read by uid 999"},
		{"a mount of the compose file that is not there", mutation{fileMounts, "hub\t/var/lib/ctrlz/nts\t/var/lib/ctrlz/nts\ttrue\t65532\t65532\t755\tdirectory\n", ""}, "hub has no bind mount at /var/lib/ctrlz/nts"},
		{"a read-only mount that is writable", mutation{fileMounts, "caddy\t/etc/caddy/Caddyfile\t/etc/caddy/Caddyfile\tfalse\t0", "caddy\t/etc/caddy/Caddyfile\t/etc/caddy/Caddyfile\ttrue\t65532"}, "the compose file says false"},
		{"a source that was not read", mutation{fileMounts, "", "api\t/x\t/x\tfalse\tunread\n"}, "want 8"},
		{"a guest under 12 GiB", mutation{fileStandardFacts, "memtotal-kib\t12800000", "memtotal-kib\t12582911"}, "host.memtotal-kib"},
		{"another profile", mutation{fileStandardFacts, "profile\tstandard", "profile\tsmall"}, "host.profile"},
		{"an unhealthy panel after the install", mutation{fileStandardFacts, "install\thealthy\t1", "install\thealthy\t0"}, "install.healthy"},
		{"a control that was not killed", mutation{fileStandardFacts, "control-rc\t137", "control-rc\t1"}, "oom.control-rc"},
		{"a kill before the reboot", mutation{fileOOM, "before-reboot\t900\t0", "before-reboot\t900\t2"}, "before-reboot: the kernel killed for memory"},
		{"a kill after the reboot", mutation{fileOOM, "after-reboot\t800\t0", "after-reboot\t800\t1"}, "after-reboot: the kernel killed for memory"},
		{"a boot that was not read", mutation{fileOOM, "before-reboot\t900\t0\n", ""}, "log of before-reboot was not read"},
		{"an empty log", mutation{fileOOM, "after-reboot\t800\t0", "after-reboot\t0\t0"}, "log of after-reboot was not read"},
		{"a search that cannot see a kill", mutation{fileOOM, "control\t830\t4", "control\t830\t0"}, "did not find the kill of the control"},
		{"a repeated install that failed", mutation{fileWays, "repeat\trc\t0", "repeat\trc\t1"}, "repeat.rc"},
		{"a repeated install that made caddy again", mutation{fileWays, "recreated\t-", "recreated\tcaddy"}, "repeat.recreated"},
		{"a repeated install that restarted the worker", mutation{fileWays, "restarted\t-", "restarted\tworker"}, "repeat.restarted"},
		{"an install that failed", mutation{fileInstall, "panel\t0", "panel\t1"}, "the panel's install ended 0"},
		{"a reboot that did not happen", mutation{fileReboot, "aaaa\tbbbb", "aaaa\taaaa"}, "never rebooted"},
		{"a panel down after the reboot", mutation{fileReboot, "45\t1", "45\t0"}, "services were not up"},
		{"doctor red after the install", mutation{fileDoctorRC, "0", "1"}, "ctrlz doctor exited"},
		{"doctor red after the reboot", mutation{fileDoctorRebootOut, "OK    row 3", "FAIL  row 3"}, "a row failed"},
		{"the placeholder dashboards", mutation{fileMeta, "WEB=real", "WEB=placeholder"}, "want the real ones"},
		{"the panel reaching out", mutation{fileDrops, "", dropLine(inWindow, "10.77.0.10", "1.1.1.1", "UDP", 53)}, "outside the table"},
		// The panel's canaries are excused by their two ports, not by their destination.
		{"the panel reaching the canary's address on 443", mutation{fileDrops, "", dropLine(inWindow, "10.77.0.10", "192.0.2.1", "TCP", 443)}, "outside the table"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeStandardLab(t)
			tc.mut.apply(t, dir)
			if got := judgeStandardDir(dir); !strings.Contains(got, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, got)
			}
		})
	}
}

// A file that is read and not required could be empty and pass, and one required and not read is evidence of nothing.
func TestStandardRequiresExactlyTheFilesItsJudgeReads(t *testing.T) {
	dir := writeStandardLab(t)
	d := &labDir{root: dir}
	if p := judgeRun(d, scenarios[scenarioStandard], []string{"a-secret-of-the-run"}); len(p) != 0 {
		t.Fatalf("a run that behaved was refused:\n%s", strings.Join(p, "\n"))
	}
	listed := map[string]bool{}
	for _, f := range scenarios[scenarioStandard].files() {
		listed[f.Path] = true
		if !d.reads[f.Path] {
			t.Errorf("%s is required and no verdict reads it", f.Path)
		}
	}
	for f := range d.reads {
		if !listed[f] {
			t.Errorf("%s is read by a verdict and not required", f)
		}
	}
}

// A run on a host too small for the machine is not a red run and proves nothing; anything else beside that marker is red.
func TestStandardJudgeOfARunThatDidNotStart(t *testing.T) {
	write := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		for rel, text := range map[string]string{
			fileMeta:   "FORMAT=1\nRUNNER_KVM=1\nSCENARIO=standard\nNODE_COMMIT=" + strings.Repeat("9c", 20) + "\nADDR_panel=10.77.0.10\n",
			fileNotRun: "reason\trunner-too-small\navailable_mib\t13823\nneeded_mib\t13824\n",
			fileSteps:  "",
		} {
			if err := os.WriteFile(filepath.Join(dir, rel), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	dir := write(t)
	if got := judgeStandardDir(dir); got != "" {
		t.Fatalf("a run that did not start was refused:\n%s", got)
	}
	if why, ok := notRunWord(dir, scenarios[scenarioStandard]); !ok || !strings.Contains(why, "nothing of it is proven") || !strings.Contains(why, "13823") {
		t.Errorf("the words of a run that did not start: %v %q", ok, why)
	}
	for _, tc := range []struct {
		name string
		mut  mutation
		want string
	}{
		{"a host that holds the machine", mutation{fileNotRun, "13823", "13824"}, "nothing kept it from running"},
		{"a script that asks for more", mutation{fileNotRun, "needed_mib\t13824", "needed_mib\t20000"}, "needs 13824"},
		{"another reason", mutation{fileNotRun, "runner-too-small", "gave-up"}, "the reason is"},
		{"no numbers", mutation{fileNotRun, "13823", "unread"}, "not two numbers"},
		{"a step that ran", mutation{fileSteps, "", "boot\tok\t1\t2\n"}, "a step ran"},
		{"another scenario's log", mutation{fileMeta, "SCENARIO=standard", "SCENARIO=base"}, `SCENARIO is "base"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := write(t)
			tc.mut.apply(t, dir)
			if got := judgeStandardDir(dir); !strings.Contains(got, tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, got)
			}
		})
	}
	// Only a scenario that may skip reads the marker: `base` with it is a run with nothing in it.
	if _, ok := notRunWord(dir, scenarios[scenarioBase]); ok {
		t.Error("base reads the marker of a run that did not start")
	}
	if got := strings.Join(judgeScenario(dir, scenarioBase, nil), "\n"); !strings.Contains(got, "steps") {
		t.Errorf("base passed a directory with the marker: %q", got)
	}
}

// The numbers and names the judge holds the run to are those of the scripts and of the tree.
//
// Mutations: a service added to PANEL_SERVICES, the least size of the machine changed in one place, a user changed in the
// compose file, or a memory variable the profile does not set.
func TestStandardConstantsAreTheTrees(t *testing.T) {
	m := regexp.MustCompile(`(?m)^PANEL_SERVICES="([^"]*)"$`).FindStringSubmatch(readScript(t, "steps.sh"))
	if m == nil {
		t.Fatal("no PANEL_SERVICES in steps.sh")
	}
	services := strings.Fields(m[1])
	slices.Sort(services)
	if !slices.Equal(services, sortedKeys(runUID)) {
		t.Errorf("runUID names %v, PANEL_SERVICES %v", sortedKeys(runUID), services)
	}
	min := "\nSC_PANEL_MIN_MIB=" + strconv.Itoa(standardSkipBelowMiB-1024) + "\n"
	if !strings.Contains(strings.ReplaceAll(readScript(t, "steps-standard.sh"), "\r", ""), min) {
		t.Errorf("steps-standard.sh does not set%q", min)
	}
	st, err := loadStandardStack()
	if err != nil {
		t.Fatal(err)
	}
	for svc := range st.services {
		if _, err := st.limit(svc); err != nil {
			t.Errorf("%s: %v", svc, err)
		}
	}
	for svc, uid := range runUID {
		if u := st.services[svc].User; u != "" && u != uid+":"+uid {
			t.Errorf("%s: compose runs it as %s, the judge wants %s", svc, u, uid)
		}
	}
	if len(st.binds("worker")) < 5 || len(st.binds("hub")) < 4 {
		t.Errorf("the host paths of worker and hub were not read: %v %v", st.binds("worker"), st.binds("hub"))
	}
}

// Every fact the judge reads is recorded by a line of the script.
//
// Mutation: a step that stops recording a reading, or a name changed on one side only.
func TestStandardStepsRecordEveryFactTheJudgeReads(t *testing.T) {
	own, base := code(readScript(t, "steps-standard.sh")), code(readScript(t, "basesteps.sh"))
	for _, f := range standardFacts {
		if !strings.Contains(own, "sfact "+f.Case+" "+f.Name+" ") {
			t.Errorf("steps-standard.sh does not record %s %s", f.Case, f.Name)
		}
	}
	for _, f := range standardRepeatFacts {
		if !regexp.MustCompile(`way_fact "\$(c|1)" ` + regexp.QuoteMeta(f.Name) + ` `).MatchString(base) {
			t.Errorf("basesteps.sh does not record %s", f.Name)
		}
	}
	for _, call := range []string{"way_install repeat", "way_after repeat"} {
		if !strings.Contains(own, call) {
			t.Errorf("steps-standard.sh does not call %q", call)
		}
	}
}

// standardStubs is the lab's start with the host's memory given, and the scenario's own step file over it.
const standardStubs = labStubs + `
. "$LABDIR/steps-standard.sh"
SCENARIO=standard
sleep() { :; }
`

// The machine takes what the host can give beside its own 1 GiB, between the two bounds; a host under the lower one ends the
// run with NOT RUN and status 0, and a host that gives no reading is a failure.
//
// Mutations: shrink the machine under the floor, drop the ceiling, fail a small host, skip a host with no reading, or send the
// canary from a client that does not exist.
func TestStandardMachineFitsTheHost(t *testing.T) {
	probe := `scenario_standard() {
  echo "mem ${MEM[panel]} profile $PANEL_PROFILE roles $ROLES"
  vm() { echo "canary from $1"; }
  step_canary_start
}
(lab_main) || echo "status $?"
[ ! -e "$WORK/started" ] || echo STARTED
`
	for _, tc := range []struct {
		name string
		mib  int
		mem  string
	}{
		{"a runner", 14200, "mem 13176 "},
		{"the least that runs", 13824, "mem 12800 "},
		{"a large host", 64000, "mem 13184 "},
	} {
		out, _, _ := runBash(t, fmt.Sprintf("AVAILABLE_KB=%d\n", tc.mib*1024)+standardStubs+probe)
		for _, want := range []string{tc.mem, "profile standard roles panel\n", "canary from panel", "STARTED"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in %q", tc.name, want, out)
			}
		}
	}

	out, _, outDir := runBash(t, fmt.Sprintf("AVAILABLE_KB=%d\n", 13823*1024)+standardStubs+probe)
	if !strings.Contains(out, "NOT RUN") || strings.Contains(out, "STARTED") || strings.Contains(out, "status") || strings.Contains(out, "mem ") {
		t.Errorf("a host one MiB short: %q", out)
	}
	// What the script wrote is what the judge accepts as a run that did not start.
	if got := judgeStandardDir(outDir); got != "" {
		t.Errorf("the judge refuses what the script wrote: %s", got)
	}
	if _, ok := notRunWord(outDir, scenarios[scenarioStandard]); !ok {
		t.Error("the run that did not start has no marker")
	}

	out, _, outDir = runBash(t, standardStubs+"VMLAB_MEMINFO=/nowhere\n"+probe)
	if !strings.Contains(out, "status 1") || strings.Contains(out, "NOT RUN") || strings.Contains(out, "STARTED") {
		t.Errorf("a host that gives no reading: %q", out)
	}
	if _, ok := notRunWord(outDir, scenarios[scenarioStandard]); ok {
		t.Error("a host with no reading was recorded as too small")
	}
}

// MemAvailable moves between two reads of it on a live host. The start of a run decides from one reading, so a host that gives
// a MiB less each time it is asked still gets the machine that its first answer sized, and a NOT RUN still names the
// scenario's own need, which is the only number the judge accepts.
//
// Mutations: read MemAvailable again for the size of the machine, for the NOT RUN test or for the memory check.
func TestStandardMemoryIsDecidedFromOneReading(t *testing.T) {
	// Each read is a subshell of the script, so the count is kept in a file.
	falling := `host_available_mib() {
  local n
  n=$(cat "$WORK/reads" 2>/dev/null || echo 0)
  echo $(( n + 1 )) >"$WORK/reads"
  echo $(( FIRST - n ))
}
scenario_standard() { echo "mem ${MEM[panel]}"; }
(lab_main) || echo "status $?"
[ ! -e "$WORK/started" ] || echo STARTED
`
	for _, tc := range []struct {
		name  string
		first int
		mem   string
	}{
		{"a runner", 14200, "mem 13176\n"},
		{"the least that runs", 13824, "mem 12800\n"},
	} {
		out, _, _ := runBash(t, fmt.Sprintf("FIRST=%d\n", tc.first)+standardStubs+falling)
		if !strings.Contains(out, tc.mem) || !strings.Contains(out, "STARTED") || strings.Contains(out, "NOT RUN") || strings.Contains(out, "status") {
			t.Errorf("%s: %q", tc.name, out)
		}
	}

	out, _, outDir := runBash(t, "FIRST=13823\n"+standardStubs+falling)
	if !strings.Contains(out, "NOT RUN") || strings.Contains(out, "STARTED") || strings.Contains(out, "status") {
		t.Errorf("a host one MiB short: %q", out)
	}
	rows := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, fileNotRun)), "\r", "")
	if want := "reason\trunner-too-small\navailable_mib\t13823\nneeded_mib\t13824\n"; rows != want {
		t.Errorf("not-run.tsv is %q, want %q", rows, want)
	}
}

// The search of the kernel log counts the kernel's words for a kill and the lines it read.
//
// Mutations: a word left out of the pattern, or a log that could not be read written as a clean one.
func TestStandardKernelReadCountsTheOOMKillersLines(t *testing.T) {
	_, _, outDir := runBash(t, standardStubs+`
RD=$WORK
vms() {
  shift
  { cat <<'STUB'
journalctl() {
  printf '%s\n' "Linux version 6.8" "sh invoked oom-killer: gfp_mask=0xcc0" "oom-kill:constraint=CONSTRAINT_MEMCG" \
    "Memory cgroup out of memory: Killed process 7 (sh)" "Out of memory: Killed process 9" "oom_reaper: reaped process 7" "Memory: 12G available"
}
STUB
    cat; } | bash -s -- "$@"
}
standard_kernel_read control
vms() { return 1; }
standard_kernel_read after-reboot
`)
	got := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileOOM))), "\r", "")
	if want := "control\t7\t5\nafter-reboot\tunread\tunread\n"; got != want {
		t.Errorf("the readings are %q, want %q", got, want)
	}
}

// The scenario signs nobody in, so the panel's own secret files are what the judge searches the logs for. Public halves and raw
// keys give nothing, no value reaches the output, and a directory that gives none fails the first step after the install.
//
// Mutations: drop the call from that step or its result, take a public half, print a value, or let an empty reading pass.
func TestStandardPutsThePanelsSecretsOnTheJudgesList(t *testing.T) {
	const files = `
vms() { shift; bash -s -- "$@"; }
panel_healthy_soon() { echo 1; }
mkdir -p "$WORK/s" "$WORK/none"
: >"$WORK/secrets.list"
printf '%048d' 7 >"$WORK/s/db_password"
printf 'kid short\nvalue %s\n' "$(printf 'k%047d' 8)" >"$WORK/s/keyring"
printf 'q%047d' 9 >"$WORK/s/policy_key_pub"
printf -- '-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----\n' "$(printf 'b%063d' 5)" >"$WORK/s/policy_key"
printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(printf 'c%063d' 6)" >"$WORK/s/node_ca_pem"
printf '\001\002\377%045d' 4 >"$WORK/s/block_root_key"
`
	out, work, _ := runBash(t, standardStubs+files+`
eval "$(declare -f standard_secrets | sed "s#/srv/ctrlz/secrets#$WORK/s#")"
step_standard_healthy || echo "status $?"
standard_secrets "$WORK/none" || echo "empty refused"
standard_secrets() { return 1; }
step_standard_healthy || echo "step refused"
`)
	got := strings.Fields(mustRead(t, filepath.Join(work, "secrets.list")))
	slices.Sort(got)
	want := []string{fmt.Sprintf("%048d", 7), fmt.Sprintf("b%063d", 5), fmt.Sprintf("k%047d", 8)}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the list is %q, want %q (%s)", got, want, out)
	}
	if strings.Contains(out, "status") || !strings.Contains(out, "empty refused") || !strings.Contains(out, "step refused") {
		t.Errorf("the output: %q", out)
	}
	for _, v := range want {
		if strings.Contains(out, v) {
			t.Error("a value was printed")
		}
	}
}

// What the step reads of Docker and of the host comes out in the columns the judge reads.
//
// Mutations: a column left out or moved, an exited container given a uid, a mount without its owner and mode.
func TestStandardLimitsStepWritesTheColumnsTheJudgeReads(t *testing.T) {
	_, _, outDir := runBash(t, standardStubs+`
export SRC=$WORK
vms() {
  shift
  { cat <<'STUB'
docker() {
  case "$*" in
    "ps -aq"*) printf 'c1\nc2\n' ;;
    *HostConfig.Memory*c1) echo 'api False 536870912 running self false' ;;
    *HostConfig.Memory*c2) echo 'migrate False 134217728 exited 0 false' ;;
    *range*c1) printf '/srv/x %s false\n\n' "$SRC" ;;
    *range*) : ;;
    *c1) echo api ;;
    *) echo migrate ;;
  esac
}
STUB
    cat; } | bash -s -- "$@"
}
step_standard_limits
`)
	rows := tsvRows(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileContainers))))
	if len(rows) != 2 || len(rows[0]) != 6 || len(rows[1]) != 6 {
		t.Fatalf("containers.tsv: %q", rows)
	}
	if rows[0][0] != "api" || rows[0][2] != "536870912" || rows[0][3] != "running" || rows[0][5] != "false" || rows[0][4] == "-" {
		t.Errorf("the row of the running container: %q", rows[0])
	}
	if rows[1][0] != "migrate" || rows[1][3] != "exited" || rows[1][4] != "-" {
		t.Errorf("the row of the ended container: %q", rows[1])
	}
	mounts := tsvRows(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileMounts))))
	if len(mounts) != 1 || len(mounts[0]) != 8 || mounts[0][0] != "api" || mounts[0][1] != "/srv/x" || mounts[0][3] != "false" || mounts[0][7] != "directory" {
		t.Errorf("mounts.tsv: %q", mounts)
	}
}

// The reboot of `standard` is of the panel alone, and the log of the boot that ends with it is read first.
func TestStandardRebootReadsTheKernelLogFirst(t *testing.T) {
	out, _, outDir := runBash(t, standardStubs+`
vms() { echo read >>"$OUT/order"; cat >/dev/null; printf '900\t0'; }
vm() { case "$*" in *boot_id) echo "boot-$RANDOM" ;; *reboot) echo reboot >>"$OUT/order" ;; esac; }
wait_ssh() { :; }
panel_healthy_soon() { echo 1; }
step_standard_reboot
`)
	if got := strings.Fields(mustRead(t, filepath.Join(outDir, "order"))); !slices.Equal(got, []string{"read", "reboot"}) {
		t.Errorf("the order is %v (%s)", got, out)
	}
	rows := tsvRows(mustRead(t, filepath.Join(outDir, "reboot.tsv")))
	if len(rows) != 1 || rows[0][0] != rolePanel || rows[0][4] != "1" {
		t.Errorf("reboot.tsv: %q", rows)
	}
}
