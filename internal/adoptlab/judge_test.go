// Package adoptlab judges the evidence that scripts/adoptlab/run.sh collects on a CI runner while it converts the old layout
// with `ctrlz adopt` (p7-panel-convert 11, job G). The script judges nothing: what each case of a group must show is written
// here alone, so a case that was not run, or ran without its fault, is a failure and never a green.
package adoptlab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// release is the version run.sh builds.
const release = "26.12.0"

// outcome is how a case must leave the panel.
type outcome int

const (
	// refused: `start` said no and nothing changed.
	refused outcome = iota + 1
	// unchanged: no run was started; the old panel stands as it did, containers and all.
	unchanged
	// untouched: a run ended before the old stack was stopped, so its very containers are still the ones that run.
	untouched
	// reverted: a run stopped the old stack and the way back brought it up again.
	reverted
	// adopted: a run committed.
	adopted
	// kept: the panel was adopted before the case and must still be.
	kept
)

type want struct {
	name    string
	outcome outcome
	// word is the refusal `start` must print; code and step are what adopt.json must hold of a run.
	word, code string
	// orCode is a second word adopt.json may hold.
	orCode string
	step   int
	// prepared says the case rehearsed first, and the rehearsal must have passed.
	prepared bool
	facts    map[string]string
	// journal are words that the journal of the case's units must hold.
	journal []string
}

// wantCases are the cases of each group, by the fault table of 11 (F numbers in run.sh). One group is one runner.
func wantCases(group string) ([]want, bool) {
	switch group {
	case "clean":
		return []want{
			{name: "clean", outcome: adopted, prepared: true, facts: map[string]string{"start_exit": "0", "status_exit": "0", "link": "symlink:/etc/hostname", "fifo": "fifo",
				"tool_at_place": "yes"}},
			{name: "second-start", outcome: kept, facts: map[string]string{"start_exit": "0", "adopt_json_same": "yes"}},
			{name: "path-unit", outcome: kept, facts: map[string]string{"reloaded": "yes"}},
			// The update hold of D109 stands after a conversion, and a bundle typed by hand is refused on it.
			{name: "held-inbox", outcome: kept, facts: map[string]string{"inbox": "0:65532 750", "import_exit": "1", "refused": "yes", "inbox_same": "yes"}},
			{name: "cleanup", outcome: kept, facts: map[string]string{"cleanup_exit": "0", "pre_left": "0"}},
		}, true
	case "faults-a":
		return []want{
			{name: "prepare-killed", outcome: unchanged, prepared: true, facts: map[string]string{"killed": "yes", "scratch_left": "yes",
				"timer_armed": "active", "scratch_after": "no", "scratch_containers": "0", "scratch_volumes": "0"}},
			{name: "refused-secret", outcome: refused, word: "secret_missing"},
			{name: "refused-env", outcome: refused, word: "env_unknown"},
			{name: "refused-node", outcome: refused, word: "node_source_unknown"},
			{name: "back-early", outcome: unchanged, prepared: true, facts: map[string]string{"fired": "1", "held": "yes", "start_exit": "0",
				"back_exit": "0", "cancelled": "yes", "status_exit": "0", "job_after": "inactive", "adopt_json": "no"}},
			{name: "kill-step2", outcome: untouched, code: "interrupted", step: 2, facts: map[string]string{"fired": "1"}},
			{name: "migrate-fails", outcome: reverted, code: "migrate_failed", step: 8},
			{name: "kill-step4", outcome: reverted, code: "interrupted", step: 4, prepared: true, facts: map[string]string{"fired": "1",
				"probe_80": "dropped", "probe_443": "dropped", "probe_9443": "dropped", "probe_old": "silent", "probe_22": "open", "tool_at_place": "yes"}},
			{name: "kill-step5", outcome: reverted, code: "interrupted", step: 5, prepared: true, facts: map[string]string{"fired": "2"}},
			{name: "kill-step8", outcome: reverted, code: "interrupted", step: 8, prepared: true, facts: map[string]string{"fired": "1", "views": "5", "rollup": "7"}},
		}, true
	case "faults-b":
		return []want{
			// The word of the failed step is a forward write, and those do not take the room put by for the way back (10): on a disk that is
			// really full it is lost, the record says interrupted, and the cause is in the journal.
			{name: "disk-full", outcome: reverted, code: "copy_failed", orCode: "interrupted", step: 5, prepared: true,
				facts: map[string]string{"fired": "1", "filled": "yes"}, journal: []string{"step 5 failed (copy_failed)"}},
			{name: "app-unhealthy", outcome: reverted, code: "services_unhealthy", step: 10, prepared: true, facts: map[string]string{"fired": "1", "app_stopped": "yes"}},
			{name: "hang-deadline", outcome: reverted, code: "interrupted", step: 8, prepared: true, facts: map[string]string{"fired": "1"}},
			{name: "node-lost", outcome: reverted, code: "node_source_lost", step: 10, prepared: true, facts: map[string]string{"fired": "1"}},
			// Five arms: the hold, the first `up` let through, the second failed, the hung look and the restart of Docker.
			{name: "back-broken", outcome: reverted, code: "interrupted", step: 6, prepared: true, facts: map[string]string{"fired": "5", "docker_down": "yes"},
				journal: []string{"step 7, which is tried again", "step 5, which is tried again"}},
			{name: "kill-step9", outcome: reverted, code: "interrupted", step: 9, prepared: true, facts: map[string]string{"fired": "1", "marker_rows": "50"}},
			{name: "kill-finish", outcome: adopted, prepared: true, facts: map[string]string{"fired": "1", "status_exit": "0"}},
		}, true
	}
	return nil, false
}

// services are the ones that stay up, on the old side and on the new one.
func services() []string {
	return []string{"admin", "api", "caddy", "clickhouse", "hub", "postgres", "valkey-admin", "valkey-api", "web-admin", "web-panel", "worker"}
}

// nodeAddrs are the made-up nodes; extraNode is the address run.sh adds to the old firewall alone in kill-step4 (F18).
func nodeAddrs() []string { return []string{"198.51.100.101", "198.51.100.103"} }

const extraNode = "198.51.100.109"

type problems []string

func (p *problems) add(where, format string, args ...any) {
	*p = append(*p, where+": "+fmt.Sprintf(format, args...))
}

// ---- evidence --------------------------------------------------------------------------------------------------------

type container struct{ id, image, state, health string }

// snapshot is what run.sh wrote of the machine before or after a case.
type snapshot struct {
	containers map[string]container
	// data are the "count" and "ch" lines, by everything but their number.
	data     map[string]string
	current  string
	tables   map[string]bool
	oldNodes map[string]bool
	units    map[string]string
	// nodeFile says the node file of the release's firewall is on the host.
	nodeFile bool
}

func parseSnapshot(text string) snapshot {
	s := snapshot{containers: map[string]container{}, data: map[string]string{}, tables: map[string]bool{}, oldNodes: map[string]bool{}, units: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 6 && f[0] == "container":
			s.containers[f[1]] = container{id: f[2], image: f[3], state: f[4], health: f[5]}
		case len(f) == 4 && f[0] == "count":
			s.data["count "+f[1]+" "+f[2]] = f[3]
		case len(f) == 3 && f[0] == "ch":
			s.data["ch "+f[1]] = f[2]
		case len(f) == 2 && f[0] == "nodefile":
			s.nodeFile = true
		case len(f) == 2 && f[0] == "current":
			s.current = f[1]
		case len(f) == 3 && f[0] == "nft":
			s.tables[f[1]+" "+f[2]] = true
		case len(f) == 2 && f[0] == "oldnode":
			s.oldNodes[f[1]] = true
		case len(f) == 3 && f[0] == "unit":
			s.units[f[1]] = f[2]
		}
	}
	return s
}

func parseFacts(text string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

type adoptFile struct {
	Release    string `json:"release"`
	StoppedAt  string `json:"stopped_at"`
	Step       int    `json:"step"`
	Result     string `json:"result"`
	Code       string `json:"code"`
	FinishedAt string `json:"finished_at"`
	RemovedAt  string `json:"removed_at"`
}

// ---- verdicts --------------------------------------------------------------------------------------------------------

// judgeSeed refuses a snapshot that could compare equal because it holds nothing: the two tenants of the fixture and their
// rows in ClickHouse must be there.
func judgeSeed(p *problems, where string, s snapshot) {
	if n, _ := strconv.Atoi(s.data["count all tenants"]); n < 2 {
		p.add(where, "the database shows %q tenants", s.data["count all tenants"])
	}
	for _, t := range []string{"a", "b"} {
		for _, table := range []string{"users", "sessions", "webauthn_credentials", "api_tokens", "profiles", "endpoints"} {
			if n, _ := strconv.Atoi(s.data["count "+t+" "+table]); n < 1 {
				p.add(where, "tenant %s shows %q rows of %s", t, s.data["count "+t+" "+table], table)
			}
		}
		if n, _ := strconv.Atoi(s.data["ch "+t]); n < 1 {
			p.add(where, "tenant %s shows %q rows in ClickHouse", t, s.data["ch "+t])
		}
	}
}

func judgeData(p *problems, where string, before, after snapshot) {
	judgeSeed(p, where+" before", before)
	judgeSeed(p, where+" after", after)
	keys := map[string]bool{}
	for k := range before.data {
		keys[k] = true
	}
	for k := range after.data {
		keys[k] = true
	}
	for k := range keys {
		if before.data[k] != after.data[k] {
			p.add(where, "%s was %q and is %q", k, before.data[k], after.data[k])
		}
	}
}

func judgeServices(p *problems, where string, s snapshot, image func(string) bool) {
	for _, name := range services() {
		c, ok := s.containers[name]
		switch {
		case !ok:
			p.add(where, "the service %s has no container", name)
		case c.state != "running" || (c.health != "healthy" && c.health != "-"):
			p.add(where, "the service %s is %s %s", name, c.state, c.health)
		case !image(c.image):
			p.add(where, "the service %s runs the image %s", name, c.image)
		}
	}
}

func releaseImage(image string) bool {
	return strings.HasPrefix(image, "ctrlz/") && strings.HasSuffix(image, ":"+release)
}

func judgeUnits(p *problems, where string, s snapshot) {
	for _, u := range []string{"ctrlz-firewall.timer", "ctrlz-acme-renew.timer"} {
		if s.units[u] != "active" {
			p.add(where, "%s is %q", u, s.units[u])
		}
	}
	// A way back that still waits, or a job that still runs, means the run is not over.
	for _, u := range []string{"ctrlz-adopt-back.timer", "ctrlz-adopt-job.service"} {
		if got := s.units[u]; got == "" || got == "active" || got == "activating" {
			p.add(where, "%s is %q", u, got)
		}
	}
	if s.tables["inet ctrlz_gate"] {
		p.add(where, "the gate of the run is still loaded")
	}
}

// judgeOldPanel: the old stack whole, under the old firewall.
func judgeOldPanel(p *problems, where string, s snapshot) {
	judgeServices(p, where, s, func(image string) bool { return image != "" && !releaseImage(image) })
	judgeUnits(p, where, s)
	if s.current != "none" {
		p.add(where, "a release is linked as current: %q", s.current)
	}
	if s.nodeFile {
		p.add(where, "the node file of the release is left")
	}
	for _, t := range []string{"inet ctrlz", "inet ctrlz_panel"} {
		if !s.tables[t] {
			p.add(where, "the table %s of the old firewall is not loaded", t)
		}
	}
}

func judgeNewPanel(p *problems, where string, s snapshot) {
	judgeServices(p, where, s, releaseImage)
	judgeUnits(p, where, s)
	if !strings.HasSuffix(s.current, "releases/"+release) {
		p.add(where, "current is %q", s.current)
	}
	if !s.tables["inet ctrlz_panel"] || s.tables["inet ctrlz"] {
		p.add(where, "the firewall of the release does not stand alone")
	}
}

func judgeSameContainers(p *problems, where string, before, after snapshot) {
	for _, name := range services() {
		if before.containers[name].id == "" || before.containers[name].id != after.containers[name].id {
			p.add(where, "the container of %s is not the one of before", name)
		}
	}
}

// caseEvidence is the directory of one case.
type caseEvidence struct {
	facts         map[string]string
	before, after snapshot
	adopt         *adoptFile
	startOut      string
}

func readCase(p *problems, dir, name string) (caseEvidence, bool) {
	var e caseEvidence
	read := func(file string, needed bool) (string, bool) {
		b, err := os.ReadFile(filepath.Join(dir, name, file))
		if err != nil {
			if needed {
				p.add(name, "%s was not written", file)
			}
			return "", false
		}
		return string(b), true
	}
	if _, ok := read("done", true); !ok {
		return e, false
	}
	before, ok1 := read("before.txt", true)
	after, ok2 := read("after.txt", true)
	facts, _ := read("facts.txt", true)
	if !ok1 || !ok2 {
		return e, false
	}
	e.before, e.after, e.facts = parseSnapshot(before), parseSnapshot(after), parseFacts(facts)
	e.startOut, _ = read("start.out", false)
	if text, ok := read("adopt.json", false); ok {
		var f adoptFile
		if err := json.Unmarshal([]byte(text), &f); err != nil {
			p.add(name, "adopt.json does not read: %v", err)
		} else {
			e.adopt = &f
		}
	}
	return e, true
}

func judgeCase(p *problems, dir string, w want) {
	e, ok := readCase(p, dir, w.name)
	if !ok {
		return
	}
	fact := func(key, value string) {
		if got, there := e.facts[key]; !there || got != value {
			p.add(w.name, "%s is %q, want %q", key, got, value)
		}
	}
	keys := make([]string, 0, len(w.facts))
	for k := range w.facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fact(k, w.facts[k])
	}
	if w.prepared {
		fact("prepare_exit", "0")
	}
	judgeData(p, w.name, e.before, e.after)
	if len(w.journal) > 0 {
		text, err := os.ReadFile(filepath.Join(dir, w.name, "journal.txt"))
		if err != nil {
			p.add(w.name, "journal.txt was not written")
		}
		for _, say := range w.journal {
			if !strings.Contains(string(text), say) {
				p.add(w.name, "the journal does not say %q", say)
			}
		}
	}

	// ran: the run was started, and adopt.json holds how it ended.
	ran := func(start, status, result string) *adoptFile {
		if start != "" {
			fact("start_exit", start)
		}
		if status != "" {
			fact("status_exit", status)
		}
		if e.adopt == nil {
			p.add(w.name, "there is no adopt.json")
			return &adoptFile{}
		}
		if e.adopt.Result != result || e.adopt.FinishedAt == "" {
			p.add(w.name, "adopt.json ends %q (finished_at %q), want %q", e.adopt.Result, e.adopt.FinishedAt, result)
		}
		return e.adopt
	}
	wentBack := func() *adoptFile {
		f := ran("0", "1", "reverted")
		if f.Code != w.code && (w.orCode == "" || f.Code != w.orCode) || f.Step != w.step {
			p.add(w.name, "the run ended at step %d with %q, want step %d with %q", f.Step, f.Code, w.step, w.code)
		}
		judgeOldPanel(p, w.name, e.after)
		return f
	}
	switch w.outcome {
	case refused:
		fact("start_exit", "9")
		if !strings.Contains(e.startOut, "refused "+w.word+":") {
			p.add(w.name, "`start` did not refuse with %s", w.word)
		}
		judgeSameContainers(p, w.name, e.before, e.after)
		judgeOldPanel(p, w.name, e.after)
	case unchanged:
		judgeSameContainers(p, w.name, e.before, e.after)
		judgeOldPanel(p, w.name, e.after)
	case untouched:
		if f := wentBack(); f.StoppedAt != "" {
			p.add(w.name, "the old stack was stopped (%s), the case is about a run that ends before that", f.StoppedAt)
		}
		judgeSameContainers(p, w.name, e.before, e.after)
	case reverted:
		if f := wentBack(); f.StoppedAt == "" {
			p.add(w.name, "the old stack was never stopped, so nothing was brought back")
		}
	case adopted:
		if f := ran("0", "0", "adopted"); f.Release != release {
			p.add(w.name, "the adopted release is %q", f.Release)
		}
		judgeNewPanel(p, w.name, e.after)
		judgePeers(p, w.name, e.facts["peers"])
	case kept:
		ran("", "", "adopted")
		judgeNewPanel(p, w.name, e.after)
	}
	if w.name == "second-start" {
		judgeSameContainers(p, w.name, e.before, e.after)
	}
	if w.name == "cleanup" {
		if e.adopt != nil && e.adopt.RemovedAt == "" {
			p.add(w.name, "adopt.json has no removed_at")
		}
		judgePeers(p, w.name, e.facts["peers"])
	}
	// F18: what the old firewall held that the new node sets do not is there again.
	if w.name == "kill-step4" && (!e.before.oldNodes[extraNode] || !e.after.oldNodes[extraNode]) {
		p.add(w.name, "the node %s of the old firewall: before %v, after %v", extraNode, e.before.oldNodes[extraNode], e.after.oldNodes[extraNode])
	}
}

// judgePeers: both nodes hold a connection to the hub of the new release.
func judgePeers(p *problems, where, peers string) {
	for _, a := range nodeAddrs() {
		if !slices.Contains(strings.Fields(peers), a) {
			p.add(where, "the node %s holds no connection to the hub (%q)", a, peers)
		}
	}
}

// judgeSecrets looks for every secret value the script knew in every file of the logs. Only the file is named.
func judgeSecrets(p *problems, dir string, secrets []string) {
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if bytes.Contains(b, []byte(s)) {
				rel, _ := filepath.Rel(dir, path)
				p.add("secrets", "%s holds a secret value", filepath.ToSlash(rel))
				break
			}
		}
		return nil
	})
	if err != nil {
		p.add("secrets", "the logs were not all read: %v", err)
	}
}

// judge is every verdict over one group's log directory, so that one red run shows every break.
func judge(dir, group string, secrets []string) []string {
	var p problems
	cases, ok := wantCases(group)
	if !ok {
		p.add("group", "there is no group %q", group)
		return p
	}
	ran, err := os.ReadFile(filepath.Join(dir, "group"))
	if err != nil || strings.TrimSpace(string(ran)) != group {
		p.add("group", "the logs are of the group %q, not of %q", strings.TrimSpace(string(ran)), group)
	}
	for _, w := range cases {
		judgeCase(&p, dir, w)
	}
	if len(secrets) == 0 {
		p.add("secrets", "the list of secret values is empty, so the logs were not searched")
	}
	judgeSecrets(&p, dir, secrets)
	return p
}
