package vmlab

// The judge of the scenario `adopt` (p7-panel-convert 11, scenario V): steps-adopt.sh writes, for each case, the facts it read, a
// snapshot before and after, adopt.json, what a client outside was answered twice a second and what the two nodes answered every
// second; everything is decided here and in adopt_nodes_judge_test.go. A case that did not run has no files and fails as such.

import (
	"encoding/json"
	"maps"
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
		run("migrate-fails", "migrate_failed", 8, map[string]string{"held": "yes", "release_secret": "listed"}),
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
	rows []string // "count ..." and "ch ..."
	// containers are every container of the project by service: id, image, image id, status, health.
	containers map[string][][]string
	// files says "present" or "absent" for each file that only the release has; backunit is what systemd says of enabling the way back.
	files    map[string]string
	backunit string
	nft      []string
	units    map[string]string
	// failed are the units of the panel, of Docker and of chrony that systemd holds as failed.
	failed  []string
	timers  []string
	current string
	// rules are the lines of the two tables of the firewall, by the table's name.
	rules map[string][]string
	// secrets are the salted digests of the secret files, by name.
	secrets map[string]string
	certs   map[string]string
	volumes map[string]string
	// numbers are "schema" (the last PostgreSQL migration), "views" (of ClickHouse) and "certrows".
	numbers map[string]string
}

func parseAdoptSnap(text string) adoptSnap {
	s := adoptSnap{containers: map[string][][]string{}, files: map[string]string{}, units: map[string]string{}, rules: map[string][]string{},
		secrets: map[string]string{}, certs: map[string]string{}, volumes: map[string]string{}, numbers: map[string]string{}}
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "count", "ch":
			s.rows = append(s.rows, l)
		case "container":
			if len(f) == 7 {
				s.containers[f[1]] = append(s.containers[f[1]], f[2:])
			}
		case "file":
			if len(f) == 3 {
				s.files[f[1]] = f[2]
			}
		case "backunit":
			s.backunit = f[1]
		case "nft":
			s.nft = append(s.nft, strings.Join(f[1:], " "))
		case "unit":
			if len(f) == 3 {
				s.units[f[1]] = f[2]
			}
		case "failed":
			s.failed = append(s.failed, f[1])
		case "timer":
			s.timers = append(s.timers, f[1])
		case "current":
			s.current = f[1]
		case "rule":
			s.rules[f[1]] = append(s.rules[f[1]], strings.Join(f[2:], " "))
		case "secret", "cert", "volume":
			if len(f) == 3 {
				map[string]map[string]string{"secret": s.secrets, "cert": s.certs, "volume": s.volumes}[f[0]][f[1]] = f[2]
			}
		case "schema", "views", "certrows":
			s.numbers[f[0]] = f[1]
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
		// "count a users 3" and "ch a 100": a line with no number ends in its name.
		if n, err := strconv.Atoi(f[len(f)-1]); err != nil || n < 1 {
			p.add(name, "%q before the case: a count of nothing proves nothing", l)
		}
	}
	if !slices.Equal(before.rows, after.rows) {
		p.add(name, "the counts changed: %v before, %v after", before.rows, after.rows)
	}
}

// adoptTimers are the timers a release enables beside the firewall's, held until the commit (9, step 2).
var adoptTimers = []string{"ctrlz-backup-base.timer", "ctrlz-backup-clickhouse.timer", "ctrlz-backup-nightly.timer",
	"ctrlz-backup-wal.timer", "ctrlz-cert-apply.timer"}

// judgeAdoptContainers: one stack and no more. A second container of a service, a service too many or an image of the other stack
// is the other panel still running beside this one.
func judgeAdoptContainers(p *problems, c adoptCase, before, after adoptSnap) {
	for _, svc := range adoptServices {
		got := after.containers[svc]
		if len(got) != 1 || got[0][3] != "running" || (got[0][4] != "healthy" && got[0][4] != "-") {
			p.add(c.name, "the containers of %s are %v after the case", svc, got)
		}
	}
	for _, svc := range slices.Sorted(maps.Keys(after.containers)) {
		got := after.containers[svc]
		if len(got) != 1 {
			p.add(c.name, "%s has %d containers", svc, len(got))
			continue
		}
		image := got[0][1]
		if c.adopted {
			// A release tags every image ctrlz/<name>:<release>; the old panel has :dev and pinned images of others.
			if !strings.HasPrefix(image, "ctrlz/") || strings.HasSuffix(image, ":dev") || strings.Contains(image, "@") {
				p.add(c.name, "%s of the adopted panel runs %s, which is not an image of the release", svc, image)
			}
			continue
		}
		// The image id beside the name: a tag may have been moved to the release's image.
		if was := before.containers[svc]; len(was) != 1 || was[0][1] != image || was[0][2] != got[0][2] {
			p.add(c.name, "%s runs %v after the way back, it ran %v before", svc, got[0][1:3], was)
		}
	}
	if !c.adopted {
		for _, svc := range slices.Sorted(maps.Keys(before.containers)) {
			if len(after.containers[svc]) == 0 {
				p.add(c.name, "%s had a container before and has none after the way back", svc)
			}
		}
	}
}

// judgeAdoptHost holds the host to the end the case must have reached.
func judgeAdoptHost(p *problems, c adoptCase, before, after adoptSnap) {
	judgeAdoptContainers(p, c, before, after)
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
	want := map[string]string{"ctrlz-firewall.timer": "active", "ctrlz-acme-renew.timer": "active", "ctrlz-adopt-back.timer": "inactive",
		"ctrlz-firewall.path": "inactive",
		// The socket too: a gate that kept Docker down may leave it failed, and nothing but a failed unit would show it.
		"docker.service": "active", "docker.socket": "active"}
	if len(after.failed) != 0 {
		p.add(c.name, "systemd holds %v as failed after the case, which the next prepare refuses", after.failed)
	}
	files := map[string]string{"nodefile": "absent", "bootrule": "absent", "srvsecrets": "absent", "composeenv": "absent"}
	if c.adopted {
		want["ctrlz-firewall.path"] = "active"
		files = map[string]string{"nodefile": "present", "bootrule": "absent", "srvsecrets": "present", "composeenv": "present"}
		for _, timer := range adoptTimers {
			if !slices.Contains(after.timers, timer) {
				p.add(c.name, "%s of the release is not running", timer)
			}
		}
	} else {
		want["ctrlz-firewall.service"] = "active"
	}
	// After a way back no held timer of the release is left running; after a reboot every timer that ran runs again (11).
	if (!c.adopted || c.reboot) && !slices.Equal(before.timers, after.timers) {
		p.add(c.name, "the running timers were %v and are %v", before.timers, after.timers)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if after.files[name] != files[name] {
			p.add(c.name, "the file %s is %q after the case, want %s", name, after.files[name], files[name])
		}
	}
	// Either end disables the way back: an enabled one would run at the next boot.
	if after.backunit == "" || after.backunit == "enabled" {
		p.add(c.name, "ctrlz-adopt-back.service is %q after the case, want it not enabled", after.backunit)
	}
	for u, state := range want {
		if after.units[u] != state {
			p.add(c.name, "%s is %q, want %s", u, after.units[u], state)
		}
	}
}

// judgeAdoptData holds what a row count does not: the secrets, the web certificate, the schemas and the files of the volumes. A
// wrong or a new key passes every count and locks every user out.
func judgeAdoptData(p *problems, c adoptCase, before, after adoptSnap) {
	if before.secrets["kek_root"] == "" {
		p.add(c.name, "the snapshot before holds no digest of kek_root: the secrets were not read")
	}
	for name, was := range before.secrets {
		if was == "unread" || after.secrets[name] != was {
			p.add(c.name, "the secret %s is another one after the case, or did not read", name)
		}
	}
	for name := range after.secrets {
		// The one secret that a release adds (p7-panel-convert 4.2), made by a run that adopts.
		if _, was := before.secrets[name]; !was && !(c.adopted && name == "clickhouse_backup_password") {
			p.add(c.name, "the secret %s is there only after the case", name)
		}
	}
	for _, host := range []string{"panel", "admin"} {
		if was := before.certs[host]; len(was) < 64 || after.certs[host] != was {
			p.add(c.name, "the certificate of the %s page was %q and is %q", host, was, after.certs[host])
		}
	}
	for _, v := range []string{"artifacts", "caddy_data"} {
		if was := before.volumes[v]; len(was) != 64 || after.volumes[v] != was {
			p.add(c.name, "the lab's file in the volume %s was %q and is %q", v, was, after.volumes[v])
		}
	}
	for _, k := range []string{"schema", "views", "certrows"} {
		was, errWas := strconv.Atoi(before.numbers[k])
		is, errIs := strconv.Atoi(after.numbers[k])
		switch {
		case errWas != nil || errIs != nil || was < 1:
			p.add(c.name, "%s did not read: %q before, %q after", k, before.numbers[k], after.numbers[k])
		case !c.adopted && is != was:
			// F4 ends on the old panel with the old schema.
			p.add(c.name, "%s was %d and is %d on the old panel", k, was, is)
		case c.adopted && is < was:
			p.add(c.name, "%s fell from %d to %d", k, was, is)
		}
	}
}

// judgeAdoptFirewall reads the rules, not the names of the tables. After a way back they are the old ones to the line; an adopted
// panel drops by policy and lists both nodes.
func judgeAdoptFirewall(p *problems, c adoptCase, before, after adoptSnap, peers []string) {
	drops := func(when, table string, rules []string) {
		for _, hook := range []string{"hook input ", "hook forward "} {
			dropped := false
			for _, l := range rules {
				if strings.Contains(l, hook) {
					if !strings.Contains(l, "policy drop") {
						p.add(c.name, "%s the case, a chain of %s at the %s does not drop by policy: %q", when, table, strings.TrimSpace(hook), l)
					}
					dropped = true
				}
			}
			if !dropped {
				p.add(c.name, "%s the case, %s has no chain at the %s", when, table, strings.TrimSpace(hook))
			}
		}
	}
	if !c.adopted {
		for _, table := range []string{"ctrlz", "ctrlz_panel"} {
			drops("before", table, before.rules[table])
			drops("after", table, after.rules[table])
			if !slices.Equal(before.rules[table], after.rules[table]) {
				p.add(c.name, "the rules of inet %s are not the ones of before", table)
			}
		}
		return
	}
	drops("after", "ctrlz_panel", after.rules["ctrlz_panel"])
	words := strings.FieldsFunc(strings.Join(after.rules["ctrlz_panel"], " "), func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
	for _, addr := range peers {
		if own, _, _ := strings.Cut(addr, ","); own == "" || !slices.Contains(words, own) {
			p.add(c.name, "inet ctrlz_panel does not list the node %q", own)
		}
	}
}

// judgeAdoptProbe reads what the client was answered. Returns the seconds the panel was closed in an adopted run.
func judgeAdoptProbe(p *problems, c adoptCase, rows [][]string) {
	var lastOld, firstNew, last int64
	var lastWho string
	closed := false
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
		// A way back lifts the gate only when the old stack is healthy (10, steps 8 and 9), so between a closed panel and the old
		// one nothing answers at all: a 502 there is the new release's Caddy seen through a leak. A boot without a run has no gate.
		if r[1] == "err" && closed && !c.adopted && !c.reboot {
			p.add(c.name, "an error answer at %d while the panel was closed: something answered through the gate", t)
			return
		}
		closed = r[1] == "none" || closed && r[1] != "old"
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
		if n["none"] == 0 {
			p.add(c.name, "the panel was never closed, so the window or the reboot did not happen under the probe")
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
		if c.reboot && n["none"] == 0 {
			p.add(c.name, "no answer was ever missing, so the probe did not see the reboot")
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
		judgeAdoptData(&p, c, before, after)
		judgeAdoptFirewall(&p, c, before, after, peers)
		// Not a node: it gets no connection to the hub at any end. node1 does, so the port is served.
		for k, v := range map[string]string{"hub_client": "closed", "hub_node": "open"} {
			if facts[k] != v {
				p.add(c.name, "%s is %q, want %q", k, facts[k], v)
			}
		}
		probe := l.d.rows(dir + "probe.tsv")
		judgeAdoptProbe(&p, c, probe)
		judgeAdoptNodes(&p, c, l, probe)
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
		if c.name == "clean" {
			// The window made a secret under the release's directory; the sweep of the logs must know it.
			if n, err := strconv.Atoi(facts["new_secrets_listed"]); err != nil || n < 1 {
				p.add(c.name, "the secrets of the release's directory were not listed for the sweep (%q)", facts["new_secrets_listed"])
			}
		}
		if c.name == "cut-step8" {
			if n, err := strconv.Atoi(facts["docker_failed_at_boot"]); err != nil || n < 1 {
				p.add(c.name, "Docker did not fail at a boot with a broken gate (%q), so nothing held it down", facts["docker_failed_at_boot"])
			}
		}
		if c.name == "second-start" {
			for _, svc := range adoptServices {
				if !slices.EqualFunc(before.containers[svc], after.containers[svc], slices.Equal[[]string]) {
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
		for _, f := range []string{"facts.txt", "before.txt", "after.txt", "probe.tsv", "adopt.json", "dns.tsv"} {
			out = append(out, requiredFile{Path: "adopt/" + c.name + "/" + f, Written: c.by})
		}
		if adoptAfter[c.name] {
			for _, f := range []string{"login.tsv", "ch.tsv", "policy.tsv", "time.tsv"} {
				out = append(out, requiredFile{Path: "adopt/" + c.name + "/" + f, Written: "adopt_after"})
			}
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
