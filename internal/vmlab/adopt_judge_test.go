package vmlab

// The judge of the scenario `adopt` (p7-panel-convert 11, scenario V): steps-adopt.sh writes, for each case, the facts it read, a
// snapshot before and after, adopt.json and what a client outside was answered twice a second; everything is decided here. A case
// that did not run has no files and fails as such.

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
)

type adoptCase struct {
	name string
	// by is the line of the script that writes the case's directory.
	by      string
	adopted bool
	// code and step are what adopt.json holds after a way back.
	code  string
	step  int
	facts map[string]string
	// reboot cases start from an end that was reached: no run of their own.
	reboot bool
}

func adoptCases() []adoptCase {
	cut := func(n string, step int, extra map[string]string) adoptCase {
		facts := map[string]string{"prepare_exit": "0", "start_exit": "0", "held": "yes", "power_cut": "yes", "status_exit": "1"}
		for k, v := range extra {
			facts[k] = v
		}
		return adoptCase{name: n, by: "adopt_power_cut " + n, code: "interrupted", step: step, facts: facts}
	}
	run := func(n, code string, step int, extra map[string]string) adoptCase {
		facts := map[string]string{"prepare_exit": "0", "start_exit": "0", "status_exit": "1"}
		for k, v := range extra {
			facts[k] = v
		}
		return adoptCase{name: n, by: "adopt_begin " + n, code: code, step: step, facts: facts}
	}
	return []adoptCase{
		run("migrate-fails", "migrate_failed", 8, nil),
		run("app-unhealthy", "services_unhealthy", 10, map[string]string{"held": "yes"}),
		run("node-moved", "node_source_lost", 10, map[string]string{"held": "yes", "moved": "yes"}),
		{name: "reboot-reverted", by: "adopt_begin reboot-reverted", reboot: true, facts: map[string]string{"rebooted": "yes"}},
		cut("cut-step5", 5, nil),
		cut("cut-step8", 8, map[string]string{"gate_broken": "yes"}),
		cut("cut-step10", 10, nil),
		{name: "clean", by: "adopt_begin clean", adopted: true,
			facts: map[string]string{"prepare_exit": "0", "start_exit": "0", "status_exit": "0", "session_left": "0"}},
		{name: "second-start", by: "adopt_begin second-start", adopted: true, facts: map[string]string{"start_exit": "0"}},
		{name: "path-unit", by: "adopt_begin path-unit", adopted: true, facts: map[string]string{"reloaded": "yes"}},
		{name: "reboot-adopted", by: "adopt_begin reboot-adopted", adopted: true, reboot: true, facts: map[string]string{"rebooted": "yes"}},
	}
}

var adoptServices = []string{"admin", "api", "caddy", "clickhouse", "hub", "postgres", "valkey-admin", "valkey-api", "web-admin", "web-panel", "worker"}

// adoptSnap is one snapshot: the lines of adopt-guest.sh's cmd_snapshot, by their first word.
type adoptSnap struct {
	rows       []string // "count ..." and "ch ..."
	containers map[string][]string
	nft        []string
	units      map[string]string
	timers     []string
	current    string
}

func parseAdoptSnap(text string) adoptSnap {
	s := adoptSnap{containers: map[string][]string{}, units: map[string]string{}}
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "count", "ch":
			s.rows = append(s.rows, l)
		case "container":
			if len(f) == 6 {
				s.containers[f[1]] = f[2:]
			}
		case "nft":
			s.nft = append(s.nft, strings.Join(f[1:], " "))
		case "unit":
			if len(f) == 3 {
				s.units[f[1]] = f[2]
			}
		case "timer":
			s.timers = append(s.timers, f[1])
		case "current":
			s.current = f[1]
		}
	}
	slices.Sort(s.timers)
	return s
}

// judgeAdoptRows: the data of both tenants is what it was, and was there to be counted.
func judgeAdoptRows(p *problems, name string, before, after adoptSnap) {
	// Six tables and ClickHouse for each tenant, and the two totals.
	if len(before.rows) != 16 {
		p.add(name, "the snapshot before holds %d counts, want 16", len(before.rows))
		return
	}
	for _, l := range before.rows {
		f := strings.Fields(l)
		if v := f[len(f)-1]; v == "0" || v == "unread" {
			p.add(name, "%q before the case: a count of nothing proves nothing", l)
		}
	}
	if !slices.Equal(before.rows, after.rows) {
		p.add(name, "the counts changed: %v before, %v after", before.rows, after.rows)
	}
}

// judgeAdoptHost holds the host to the end the case must have reached.
func judgeAdoptHost(p *problems, c adoptCase, before, after adoptSnap) {
	for _, svc := range adoptServices {
		got := after.containers[svc]
		// image, status, health after the id
		if len(got) != 4 || got[2] != "running" || (got[3] != "healthy" && got[3] != "-") {
			p.add(c.name, "the container of %s is %v after the case", svc, got)
			continue
		}
		was := before.containers[svc]
		if !c.adopted && (len(was) != 4 || was[1] != got[1]) {
			p.add(c.name, "%s runs %s after the way back, it ran %v before", svc, got[1], was)
		}
	}
	if slices.Contains(after.nft, "inet ctrlz_gate") {
		p.add(c.name, "the gate is still loaded")
	}
	if !slices.Contains(after.nft, "inet ctrlz_panel") {
		p.add(c.name, "the table inet ctrlz_panel is missing")
	}
	if old := slices.Contains(after.nft, "inet ctrlz"); old == c.adopted {
		p.add(c.name, "the old table inet ctrlz present: %v", old)
	}
	if (after.current != "none") != c.adopted || after.current == "" {
		p.add(c.name, "current is %q", after.current)
	}
	want := map[string]string{"ctrlz-firewall.timer": "active", "ctrlz-acme-renew.timer": "active", "ctrlz-adopt-back.timer": "inactive"}
	if !c.adopted {
		want["ctrlz-firewall.service"] = "active"
		// No held timer of the release is left running.
		if !slices.Equal(before.timers, after.timers) {
			p.add(c.name, "the running timers were %v and are %v", before.timers, after.timers)
		}
	}
	for u, state := range want {
		if after.units[u] != state {
			p.add(c.name, "%s is %q, want %s", u, after.units[u], state)
		}
	}
}

// judgeAdoptProbe reads what the client was answered. Returns the seconds the panel was closed in an adopted run.
func judgeAdoptProbe(p *problems, c adoptCase, rows [][]string) {
	var lastOld, firstNew, last int64
	var lastWho string
	n := map[string]int{}
	for _, r := range rows {
		if len(r) != 2 {
			continue
		}
		t, err := strconv.ParseInt(r[0], 10, 64)
		if err != nil {
			p.add(c.name, "probe row %v holds no time", r)
			return
		}
		last, lastWho = t, r[1]
		n[r[1]]++
		switch {
		case r[1] == "old":
			lastOld = t
			if firstNew != 0 && c.adopted {
				p.add(c.name, "the old panel answered at %d, after the new one had", t)
				return
			}
		case r[1] == "new" && firstNew == 0:
			firstNew = t
		}
	}
	if last == 0 {
		p.add(c.name, "the probe wrote no row")
		return
	}
	switch {
	case !c.adopted:
		// Never open in between: nothing of the new stack is ever answered from outside when the run goes back.
		if n["new"] != 0 {
			p.add(c.name, "%d answers of something that is not the old panel, first at %d", n["new"], firstNew)
		}
		if lastWho != "old" {
			p.add(c.name, "the old panel does not answer at the end (%q)", lastWho)
		}
		if !c.reboot && n["none"] == 0 {
			p.add(c.name, "the panel was never closed, so the window did not happen under the probe")
		}
	default:
		if lastWho != "new" {
			p.add(c.name, "the release does not answer at the end (%q)", lastWho)
		}
		if c.name == "clean" {
			// The limit of the forward run (6.5) with a minute for a slow runner.
			if lastOld == 0 || firstNew-lastOld > 660 {
				p.add(c.name, "closed from %d to %d: more than 11 minutes, or the old panel was never seen", lastOld, firstNew)
			}
		} else if n["old"] != 0 {
			p.add(c.name, "the old panel answered after the conversion")
		}
	}
}

func judgeAdopt(l *labRun) []string {
	var p problems
	peers := []string{l.m["ADDR_node1"], l.m["ADDR_node2"]}
	for _, c := range adoptCases() {
		dir := "adopt/" + c.name + "/"
		facts := map[string]string{}
		for _, line := range strings.Split(l.d.read(dir+"facts.txt"), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				facts[k] = v
			}
		}
		for k, v := range c.facts {
			if facts[k] != v {
				p.add(c.name, "%s is %q, want %q", k, facts[k], v)
			}
		}
		before, after := parseAdoptSnap(l.d.read(dir+"before.txt")), parseAdoptSnap(l.d.read(dir+"after.txt"))
		judgeAdoptRows(&p, c.name, before, after)
		judgeAdoptHost(&p, c, before, after)
		judgeAdoptProbe(&p, c, l.d.rows(dir+"probe.tsv"))
		var state struct {
			Result     string `json:"result"`
			Code       string `json:"code"`
			Step       int    `json:"step"`
			FinishedAt string `json:"finished_at"`
		}
		if err := json.Unmarshal([]byte(l.d.read(dir+"adopt.json")), &state); err != nil {
			p.add(c.name, "adopt.json does not read: %v", err)
		}
		result := "reverted"
		if c.adopted {
			result = "adopted"
		}
		if state.Result != result || state.FinishedAt == "" {
			p.add(c.name, "adopt.json says result %q, finished %q, want a finished %q", state.Result, state.FinishedAt, result)
		}
		if c.code != "" && (state.Code != c.code || state.Step != c.step) {
			p.add(c.name, "the run ended at step %d with %q, want step %d with %q", state.Step, state.Code, c.step, c.code)
		}
		if c.name == "cut-step8" {
			if n, err := strconv.Atoi(facts["docker_failed_at_boot"]); err != nil || n < 1 {
				p.add(c.name, "Docker did not fail at a boot with a broken gate (%q), so nothing held it down", facts["docker_failed_at_boot"])
			}
		}
		if c.name == "second-start" {
			for _, svc := range adoptServices {
				if !slices.Equal(before.containers[svc], after.containers[svc]) {
					p.add(c.name, "the second start changed the container of %s", svc)
				}
			}
		}
		// Every case that reads the hub: both nodes hold a connection from their own address.
		if v, ok := facts["peers"]; ok || c.reboot || c.name == "clean" || strings.HasPrefix(c.name, "cut-") {
			for _, addr := range peers {
				if own, _, _ := strings.Cut(addr, ","); own == "" || !slices.Contains(strings.Fields(v), own) {
					p.add(c.name, "the hub holds no connection from %q (%q)", own, v)
				}
			}
		}
	}
	return p
}

func adoptFiles() []requiredFile {
	var out []requiredFile
	for _, c := range adoptCases() {
		for _, f := range []string{"facts.txt", "before.txt", "after.txt", "probe.tsv", "adopt.json"} {
			out = append(out, requiredFile{Path: "adopt/" + c.name + "/" + f, Written: c.by})
		}
	}
	return out
}

func init() {
	registerScenario(scenario{
		Word: "adopt",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "release", "migrate-fails", "app-unhealthy",
			"node-moved", "reboot-reverted", "cut-step5", "cut-step8", "cut-step10", "clean", "second-start", "path-unit",
			"reboot-adopted", "canary-end"},
		Budget:   240 * time.Minute,
		Nodes:    []string{roleNode1, roleNode2},
		Files:    adoptFiles(),
		Judge:    judgeAdopt,
		OldPanel: true,
	})
}
