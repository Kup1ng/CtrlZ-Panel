package vmlab

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"gopkg.in/yaml.v3"
)

// The scenario `standard` (p6-ops 11.6.1, T-373, D220): the panel alone, installed with --profile standard, on a machine of at
// least 12 GiB of MemTotal. It judges what Docker and the kernel say about the running stack: the memory limit of every
// container against deploy/compose/profiles/standard.env, the user each service runs as and what its bind mounts allow it, no
// OOM kill, and the same healthy panel after a repeated install and a reboot. The script is scripts/vmlab/steps-standard.sh.

const (
	scenarioStandard = "standard"

	fileContainers      = "standard/containers.tsv"
	fileMounts          = "standard/mounts.tsv"
	fileStandardFacts   = "standard/facts.tsv"
	fileOOM             = "standard/oom.tsv"
	fileDoctorRebootRC  = "standard/doctor-reboot.rc"
	fileDoctorRebootOut = "standard/doctor-reboot.txt"

	composeFile     = "../../deploy/compose/docker-compose.yml"
	standardEnvFile = "../../deploy/compose/profiles/standard.env"
)

const standardBudget = 90 * time.Minute

// standardSkipBelowMiB is what the host must have available: the least the machine is given (SC_PANEL_MIN_MIB of
// steps-standard.sh; a test holds the two to each other) and the host's own 1 GiB.
const standardSkipBelowMiB = 12800 + 1024

// runUID is each long-running service of the panel and the user its main process runs as (p6-ops 9.4).
var runUID = map[string]string{
	"caddy": "65532", "api": "65532", "admin": "65532", "worker": "65532", "hub": "65532", "web-panel": "65532", "web-admin": "65532",
	"postgres": "999", "valkey-api": "999", "valkey-admin": "999", "clickhouse": "101",
}

func init() {
	registerScenario(scenario{
		Word: scenarioStandard,
		Steps: []string{"boot", "canary-start", "install-panel", "healthy", "doctor", "limits", "repeat", "reboot", "doctor-reboot",
			"oom", "canary-end"},
		Budget:       standardBudget,
		PanelOnly:    true,
		SkipBelowMiB: standardSkipBelowMiB,
		Files:        standardFiles,
		Judge:        judgeStandard,
	})
}

// standardFiles are the files judgeStandard reads. TestStandardRequiresExactlyTheFilesItsJudgeReads holds the list to them.
var standardFiles = []requiredFile{
	{Path: fileInstall},
	{Path: fileWays},
	{Path: fileContainers},
	{Path: fileMounts},
	{Path: fileStandardFacts},
	{Path: fileOOM},
	{Path: fileReboot},
	{Path: fileDoctorRC},
	{Path: fileDoctorOut},
	{Path: fileDoctorRebootRC},
	{Path: fileDoctorRebootOut},
}

// standardFacts are the single readings of the run (standard/facts.tsv). 137 is the exit of a container the kernel killed: the
// positive control of the search of the kernel log.
var standardFacts = slices.Concat(
	ofCase("install", "healthy", "1"),
	ofCase("host", "memtotal-kib", ">="+strconv.Itoa(hostcheck.StandardMinMemKiB), "profile", hostcheck.ProfileStandard),
	ofCase("oom", "control-rc", "137"),
)

// standardRepeatFacts are what the repeated install shows (install/ways.tsv): nothing made again and nothing restarted.
var standardRepeatFacts = ofCase("repeat", "rc", "0", "healthy", "1", "services-before", strconv.Itoa(panelServiceCount),
	"services-after", strconv.Itoa(panelServiceCount), "recreated", "-", "restarted", "-", "admin-exists", "1")

func judgeStandard(l *labRun) []string {
	d := l.d
	var out []string
	add := func(p []string) { out = append(out, p...) }
	add(judgeRealWeb(l.m))
	add(judgeStandardInstall(d.rows(fileInstall)))
	add(judgeFacts("standard", d.rows(fileStandardFacts), standardFacts))
	add(judgeDoctor(d.read(fileDoctorRC), d.read(fileDoctorOut)))
	containers, mounts := d.rows(fileContainers), d.rows(fileMounts)
	if st, err := loadStandardStack(); err != nil {
		add([]string{"limits: " + err.Error()})
	} else {
		add(judgeLimits(containers, st))
		add(judgeMounts(mounts, st))
	}
	add(judgeFacts("repeat", d.rows(fileWays), standardRepeatFacts))
	add(judgeRebootOf(d.rows(fileReboot), []string{rolePanel}))
	add(judgeDoctor(d.read(fileDoctorRebootRC), d.read(fileDoctorRebootOut)))
	add(judgeOOM(d.rows(fileOOM)))
	return out
}

// judgeStandardInstall: the one machine of the run was installed, and its install ended 0.
func judgeStandardInstall(rows [][]string) []string {
	var p problems
	if len(rows) != 1 || len(rows[0]) != 2 || rows[0][0] != rolePanel || rows[0][1] != "0" {
		p.add("install", "first.tsv must say that the panel's install ended 0, and says %q", rows)
	}
	return p
}

// composeService is what the judge reads of a service of the compose file.
type composeService struct {
	MemLimit string   `yaml:"mem_limit"`
	User     string   `yaml:"user"`
	Volumes  []string `yaml:"volumes"`
}

// standardStack is the compose file of the tree and the lines of standard.env: what the release that was installed was built from.
type standardStack struct {
	services map[string]composeService
	env      map[string]string
}

func loadStandardStack() (standardStack, error) {
	var st standardStack
	b, err := os.ReadFile(composeFile)
	if err != nil {
		return st, err
	}
	var doc struct {
		Services map[string]composeService `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return st, fmt.Errorf("the compose file does not parse: %w", err)
	}
	e, err := os.ReadFile(standardEnvFile)
	if err != nil {
		return st, err
	}
	st.services, st.env = doc.Services, map[string]string{}
	for _, l := range strings.Split(string(e), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && !strings.HasPrefix(k, "#") {
			st.env[k] = v
		}
	}
	if len(st.services) == 0 {
		return st, errors.New("the compose file has no service")
	}
	return st, nil
}

var (
	reComposeVar = regexp.MustCompile(`^\$\{([A-Z0-9_]+)(?::-[^}]*)?\}$`)
	reSize       = regexp.MustCompile(`^([0-9]+)([bkmg]?)$`)
)

// limit is the memory limit of a service under the profile, in bytes. A variable the profile does not name is an error and not
// the compose file's default: the default is the small profile's, and a renamed variable would pass against it.
func (s standardStack) limit(service string) (int64, error) {
	v := s.services[service].MemLimit
	if m := reComposeVar.FindStringSubmatch(v); m != nil {
		x, ok := s.env[m[1]]
		if !ok {
			return 0, fmt.Errorf("standard.env does not set %s", m[1])
		}
		v = x
	}
	m := reSize.FindStringSubmatch(v)
	if m == nil {
		return 0, fmt.Errorf("the memory limit %q is not a size", v)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, err
	}
	shift := map[string]int{"": 0, "b": 0, "k": 10, "m": 20, "g": 30}[m[2]]
	return n << shift, nil
}

// composeBind is a volume of a service that is a path of the host.
type composeBind struct {
	Dst string
	RW  bool
}

func (s standardStack) binds(service string) []composeBind {
	var out []composeBind
	for _, v := range s.services[service].Volumes {
		f := strings.Split(v, ":")
		if len(f) < 2 || !strings.HasPrefix(f[0], "/") && !strings.HasPrefix(f[0], ".") {
			continue // a named volume
		}
		out = append(out, composeBind{Dst: f[1], RW: len(f) < 3 || f[2] != "ro"})
	}
	return out
}

// judgeLimits reads standard/containers.tsv (service, oneoff, memory limit in bytes, state, uid of the main process, OOM
// killed): every container of the stack has the limit the profile gives it and was not killed, and each long-running service
// runs once, as its own user.
func judgeLimits(rows [][]string, st standardStack) []string {
	var p problems
	running := map[string]int{}
	for _, r := range rows {
		if len(r) != 6 {
			p.add("limits", "a row has %d fields, want 6: %q", len(r), r)
			continue
		}
		svc, oneoff, mem, status, uid, killed := r[0], r[1], r[2], r[3], r[4], r[5]
		if _, ok := st.services[svc]; !ok {
			p.add("limits", "a container of %q, which the compose file does not have", svc)
			continue
		}
		if want, err := st.limit(svc); err != nil {
			p.add("limits", "%s: %v", svc, err)
		} else if mem != strconv.FormatInt(want, 10) {
			p.add("limits", "%s has a memory limit of %s bytes, the profile standard gives it %d", svc, mem, want)
		}
		if killed != "false" {
			p.add("limits", "%s: OOMKilled is %q", svc, killed)
		}
		if status != "running" {
			continue
		}
		switch want, long := runUID[svc]; {
		case !long || oneoff != "False":
			p.add("users", "a container of %s runs that is not one of the long-running services", svc)
		case uid != want:
			p.add("users", "%s runs as uid %s, want %s", svc, uid, want)
			running[svc]++
		default:
			running[svc]++
		}
	}
	for _, svc := range sortedKeys(runUID) {
		if running[svc] != 1 {
			p.add("limits", "%s has %d running containers, want 1", svc, running[svc])
		}
	}
	return p
}

// judgeMounts reads standard/mounts.tsv (service, destination, source, writable, owner uid, gid, mode, kind) for the
// long-running services: each host path of the compose file is mounted as it says, what a service writes is its own user's, and
// what it only reads it can read and nobody but the owner can write.
func judgeMounts(rows [][]string, st standardStack) []string {
	var p problems
	seen := map[string]bool{} // "service destination" to writable
	for _, r := range rows {
		if len(r) != 8 {
			p.add("mounts", "a row has %d fields, want 8 (a source that could not be read leaves fewer): %q", len(r), r)
			continue
		}
		svc, dst, src, rw, uid, mode, kind := r[0], r[1], r[2], r[3], r[4], r[6], r[7]
		want, ok := runUID[svc]
		if !ok {
			continue // a one-shot that has ended
		}
		seen[svc+" "+dst] = rw == "true"
		m, err := strconv.ParseUint(mode, 8, 32)
		if err != nil {
			p.add("mounts", "%s: the mode %q of %s is not octal", svc, mode, src)
			continue
		}
		if rw == "true" {
			if uid != want || m&0o200 == 0 {
				p.add("mounts", "%s writes %s, which its uid %s does not own with write access: owner %s, mode %s", svc, src, want, uid, mode)
			}
			continue
		}
		read := uint64(0o4)
		if kind == "directory" {
			read = 0o5
		}
		if m&read != read && (uid != want || m&(read<<6) != read<<6) {
			p.add("mounts", "%s: %s cannot be read by uid %s: owner %s, mode %s", svc, src, want, uid, mode)
		}
		if m&0o022 != 0 {
			p.add("mounts", "%s: %s is mounted read-only and can be written by others than its owner: mode %s", svc, src, mode)
		}
	}
	for _, svc := range sortedKeys(runUID) {
		for _, b := range st.binds(svc) {
			rw, ok := seen[svc+" "+b.Dst]
			switch {
			case !ok:
				p.add("mounts", "%s has no bind mount at %s, which the compose file gives it", svc, b.Dst)
			case rw != b.RW:
				p.add("mounts", "%s: the mount at %s is writable: %v, the compose file says %v", svc, b.Dst, rw, b.RW)
			}
		}
	}
	return p
}

// judgeOOM reads standard/oom.tsv (phase, lines of the kernel log that were read, lines of the OOM killer among them): the two
// boots of the run were read and hold no kill, and the search found the kill of the control.
func judgeOOM(rows [][]string) []string {
	var p problems
	type reading struct{ lines, hits int }
	got := map[string]reading{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("oom", "a row has %d fields, want 3: %q", len(r), r)
			continue
		}
		lines, e1 := strconv.Atoi(r[1])
		hits, e2 := strconv.Atoi(r[2])
		if _, dup := got[r[0]]; dup || e1 != nil || e2 != nil {
			p.add("oom", "a row is given twice or holds no two numbers: %q", r)
			continue
		}
		got[r[0]] = reading{lines, hits}
	}
	for _, phase := range []string{"before-reboot", "after-reboot"} {
		switch v, ok := got[phase]; {
		case !ok || v.lines <= 0:
			p.add("oom", "the kernel log of %s was not read", phase)
		case v.hits != 0:
			p.add("oom", "%s: the kernel killed for memory (%d lines of its log)", phase, v.hits)
		}
	}
	if c, ok := got["control"]; !ok || c.hits <= got["after-reboot"].hits {
		p.add("oom", "the search did not find the kill of the control, so its clean readings prove nothing")
	}
	return p
}

// The vmlab job asks the same before it spends a HeroUI download on a run that would end NOT RUN (.github/ci/vmlab.sh). That
// file is in the published tree alone (the work tree has no .github), and an overlay from before the hand-over of the
// dashboards spends none, so both pass.
//
// Mutation: SC_PANEL_MIN_MIB raised and the job's number left, or the number written a second time.
func TestStandardNeedIsTheOneTheVMLabJobAsks(t *testing.T) {
	b, err := os.ReadFile(repoPath(t, ".github", "ci", "vmlab.sh"))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "VMLAB_WEB_TAG") {
		return
	}
	if p := judgeOverlayStandardNeed(string(b)); p != "" {
		t.Error(p)
	}
}

var reOverlayStandardNeed = regexp.MustCompile(`(?m)^STANDARD_NEED_MIB=([0-9]+)$`)

func judgeOverlayStandardNeed(script string) string {
	m := reOverlayStandardNeed.FindAllStringSubmatch(script, -1)
	if len(m) != 1 || m[0][1] != strconv.Itoa(standardSkipBelowMiB) {
		return fmt.Sprintf(".github/ci/vmlab.sh must say STANDARD_NEED_MIB=%d once, it says %q", standardSkipBelowMiB, m)
	}
	return ""
}

// Mutation: a check of the overlay's number that takes any number.
func TestOverlayStandardNeedIsJudged(t *testing.T) {
	good := "STANDARD_NEED_MIB=" + strconv.Itoa(standardSkipBelowMiB) + "\n"
	if p := judgeOverlayStandardNeed("x\n" + good); p != "" {
		t.Errorf("the right number is refused: %s", p)
	}
	for _, bad := range []string{"", "STANDARD_NEED_MIB=1024\n", good + good, "# " + good} {
		if judgeOverlayStandardNeed(bad) == "" {
			t.Errorf("%q passes", bad)
		}
	}
}
