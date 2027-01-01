package vmlab

// The judge of the scenario `firstcat` (p6-ops 11.6.1): the first catalogue night of docs/runbooks/first-catalogue.md (NR11),
// rehearsed by scripts/vmlab/steps-firstcat.sh. The script writes what it did and what it read under adopt/CASE; here is the
// verdict, one function for each case, and one over the client's series of the whole run. A fact that a step did not write is a
// finding of its own, so a step that died half way cannot read as one that kept its promise.
//
// Every bound comes from a sentence of the runbook, of the spec or of the product, named where the bound is declared, and none
// from what a run happened to take.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/basegen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
)

const (
	// What the names answer. SUFFIX is FAULT_SUFFIX of faultlib.sh; the two addresses are FC_REDIRECT of firstcatlib.sh, a
	// documentation address that nothing serves, and ADOPT_SOURCE's neighbour adoptAllowed, the lab's site.
	fcSuffix   = "vmlab-faults.com"
	fcRedirect = "192.0.2.10"

	// Runbook section 4, step 5: "for 10 minutes at most ... one version is current"; the panel's numbers table: "no current
	// version after 10 minutes" is where the night acts.
	fcBuildMax = 600.0
	// Step 4 is the import at 01:30 and step 6 says "Both have it by 01:40".
	fcBothMax = 600.0
	// Step 6 again, from a version that is current (01:33) to both nodes (01:40). Later cases that publish a version wait as
	// long as the night may for a current one and then as long as the nodes may for it.
	fcNodesMax = 420.0
	// Step 6: the primary follows "60 s after that heartbeat, at most 120 s after the entry was written" (rollout.go).
	fcSoak = 60.0
	fcCap  = 120.0
	// fcTick is how often the client asks each stream, so how exactly the first answer of a kind places a change.
	fcTick = 1.0
	// fcSlop covers a time of a fact, which is in whole seconds, and a question in flight at it.
	fcSlop = 2.0
	// fcSkew is what the clocks of the client, which times the series, and of the panel, which times the import, may differ by.
	// They are two virtual machines of one host; it only widens the moment in which either answer is right.
	fcSkew = 5.0
	// Section 6, D: the node tries a failed fetch again "from 1 s up to every 5 minutes", and a node that was cut from the panel
	// must also dial the hub again (nfFreeBack).
	fcCatchUp = 300.0 + nfFreeBack
	// Section 7, step 9: the catalogue set aside is "still so after 15 minutes".
	fcAsideHold = 900.0

	// The limits of the table of section 5. The panel: under 10 GB free or under 2500 MB of memory there is no night, and a
	// disk that falls by more than 1 GB is acted on. A node: under 5 GB free there is no night, and ctrlz-dns more than 200 MB
	// above its figure of before is written down as a fault.
	fcPanelFreeMin   = 10e9
	fcPanelMemoryMin = 2500e6
	fcPanelFallMax   = 1e9
	fcNodeFreeMin    = 5e9
	fcDNSGrowthMax   = 200e6

	// The planted name of the held-inbox case, as inbox_files (every byte a terminal would obey as ?) and inbox_list (ls -b)
	// print it.
	fcPlantedShown  = ".planted?[8m"
	fcPlantedListed = `.planted\033[8m`

	// The inbox is read every 15 s (p6-ops 12) and a file the worker cannot remove is read on every pass (section 4, "A file
	// already in the inbox"). The step waits 120 s, so eight passes; two are allowed for the phase and the length of a pass.
	fcHeldReadsMin = 120/15 - 2
	// The probe of section 4 asks once a second, and the lab watches for two times five minutes before it reads it.
	fcProbeAsksMin = 600
)

var (
	fcKinds = []string{"blk", "ok", "svc", "gov", "red"}
	// fcStateCases are the cases that write the state they began and ended in (fc_state), in the order the script runs them.
	// convert writes the state it ends in alone: what it began with is the old panel.
	fcStateCases = []string{"convert", "day-reading", "held-inbox", "refused", "held-base", "night", "location", "restart-dns",
		"restart-node", "aside", "aside-damaged", "second-base", "restore", "add-name", "build-fails"}
	// fcStopsDocker are the cases that stop the panel's Docker, after which the worker is a new one.
	fcStopsDocker = []string{"restart-dns", "restart-node"}
	// fcNamedMax is how long the panel may take to say what a node's Heartbeat says: a Heartbeat every 5 s, a node's row
	// written at most every 30 s (hubtel.BeatEvery) on a pass every 5 s (hubtel's BeatTick), and 20 s for the lab's own words
	// and reads between the moment it times from and the read that sees it.
	fcNamedMax = (zone.Inputs().HeartbeatEvery + hubtel.BeatEvery + 5*time.Second + 20*time.Second).Seconds()
)

// fcCases are the cases whose facts say what a step did, each with the text by which the script begins it.
var fcCases = map[string]string{
	"xray": "nf_case xray", "node-release": "fc_case node-release", "profile": "fc_case profile", "hold": "fc_case hold",
	"convert": "fc_case convert", "backup": "fc_case backup", "day-reading": "fc_begin day-reading", "held-inbox": "fc_begin held-inbox",
	"refused": "fc_begin refused", "held-base": "fc_begin held-base", "night": "fc_begin night", "location": "fc_begin location",
	"restart-dns": "fc_begin restart-dns", "restart-node": "fc_begin restart-node", "aside": "fc_begin aside",
	"aside-damaged": "fc_begin aside-damaged", "second-base": "fc_begin second-base", "restore": "fc_begin restore",
	"add-name": "fc_begin add-name", "build-fails": "fc_begin build-fails", "numbers": "fc_case numbers",
}

// fcWords are the files beside the facts that the verdict reads, each with the text by which the script writes it. A file that
// may rightly be empty (the refusals of a file the worker never took, say) is not among them.
var fcWords = []requiredFile{
	{Path: "adopt/run/dns.tsv", Written: "adopt_dns_start run"},
	{Path: "adopt/profile/policy.tsv", Written: "adopt/profile/policy.tsv"},
	{Path: "adopt/convert/drift.out", Written: "adopt_tool drift"},
	{Path: "adopt/backup/backup.txt", Written: "fc_word backup"},
	{Path: "adopt/day-reading/day.txt", Written: "fc_word day reading_day"},
	{Path: "adopt/day-reading/see.tsv", Written: "fc_see day"},
	{Path: "adopt/held-inbox/refusals-wrong-key.log", Written: "refusals-$f.log"},
	{Path: "adopt/held-inbox/inbox.txt", Written: "fc_word inbox inbox_list"},
	{Path: "adopt/held-inbox/inbox-files.txt", Written: "fc_word inbox-files"},
	{Path: "adopt/held-inbox/import-closed.txt", Written: "fc_word import-closed"},
	{Path: "adopt/refused/verify-wrong-key.txt", Written: `fc_word "verify-$f"`},
	{Path: "adopt/refused/verify-expired.txt", Written: `fc_word "verify-$f"`},
	{Path: "adopt/refused/import-wrong-key.txt", Written: `fc_word "import-$f"`},
	{Path: "adopt/refused/import-expired.txt", Written: `fc_word "import-$f"`},
	{Path: "adopt/refused/refusals-wrong-key.log", Written: "refusals-$f.log"},
	{Path: "adopt/refused/refusals-expired.log", Written: "refusals-$f.log"},
	{Path: "adopt/held-base/import-held.txt", Written: `fc_word "import-$1"`},
	{Path: "adopt/held-base/after.txt", Written: "fc_word after "},
	{Path: "adopt/night/verify.txt", Written: "fc_word verify "},
	{Path: "adopt/night/before.txt", Written: "fc_word before "},
	{Path: "adopt/night/bundles-before.txt", Written: "fc_word bundles-before"},
	{Path: "adopt/night/bundles-after.txt", Written: "fc_word bundles-after"},
	{Path: "adopt/night/bundles-end.txt", Written: "fc_word bundles-end"},
	{Path: "adopt/night/names-before.txt", Written: "fc_word names-before"},
	{Path: "adopt/night/doctor-open.txt", Written: "fc_word doctor-open"},
	{Path: "adopt/night/import.txt", Written: "fc_word import "},
	{Path: "adopt/night/rollout.tsv", Written: "rollout.tsv"},
	{Path: "adopt/night/after-import.txt", Written: "fc_word after-import"},
	{Path: "adopt/night/names-after.txt", Written: "fc_word names-after"},
	{Path: "adopt/night/watch-1.txt", Written: `fc_word "watch-$i"`},
	{Path: "adopt/night/watch-2.txt", Written: `fc_word "watch-$i"`},
	{Path: "adopt/night/probe.txt", Written: "fc_word probe probe_read"},
	{Path: "adopt/night/doctor.txt", Written: "fc_word doctor night_doctor"},
	{Path: "adopt/location/see.tsv", Written: "fc_see without"},
	{Path: "adopt/restart-dns/names.txt", Written: "fc_word names names"},
	{Path: "adopt/restart-node/names.txt", Written: "fc_word names names"},
	{Path: "adopt/aside/names-aside.txt", Written: "fc_word names-aside"},
	{Path: "adopt/aside/names-back.txt", Written: "fc_word names-back"},
	{Path: "adopt/aside/policy.tsv", Written: "adopt/aside/policy.tsv"},
	{Path: "adopt/aside/rollout.tsv", Written: "rollout.tsv"},
	{Path: "adopt/second-base/import-second.txt", Written: `fc_word "import-$1"`},
	{Path: "adopt/second-base/names.txt", Written: "fc_word names names"},
	{Path: "adopt/restore/names.txt", Written: "fc_word names names"},
	{Path: "adopt/add-name/names.txt", Written: "fc_word names names"},
	{Path: "adopt/build-fails/import-buildfail.txt", Written: `fc_word "import-$1"`},
	{Path: "adopt/build-fails/alerts.txt", Written: "fc_word alerts alerts"},
	{Path: "adopt/numbers/alerts.txt", Written: `fc_word alerts "alerts; compiler_reasons"`},
}

func fcFiles() []requiredFile {
	out := slices.Clone(fcWords)
	for _, name := range sortedKeys(fcCases) {
		out = append(out, requiredFile{Path: "adopt/" + name + "/facts.txt", Written: fcCases[name]})
	}
	return out
}

func init() {
	registerScenario(scenario{
		Word: "firstcat",
		Steps: []string{"boot", "canary-start", "install-panel", "install-nodes", "xray", "node-release", "profile", "hold", "convert",
			"backup", "day-reading", "held-inbox", "refused", "held-base", "night", "location", "restart-dns", "restart-node", "aside",
			"aside-damaged", "second-base", "restore", "add-name", "build-fails", "numbers", "canary-end"},
		Budget:   240 * time.Minute,
		Nodes:    []string{roleNode1, roleNode2},
		Files:    fcFiles(),
		Judge:    judgeFirstCat,
		OldPanel: true,
	})
}

// fcJudge is one verdict over a run. The boot, the canaries and the two installs write no facts: the common checks hold them.
type fcJudge struct {
	l     *labRun
	p     problems
	facts map[string]fcFacts
}

func judgeFirstCat(l *labRun) []string {
	j := &fcJudge{l: l, facts: map[string]fcFacts{}}
	for _, name := range sortedKeys(fcCases) {
		j.facts[name] = fcReadFacts(l, &j.p, name)
	}
	j.xray()
	j.nodeRelease()
	j.profile()
	j.hold()
	j.convert()
	j.backup()
	j.states()
	j.dayReading()
	j.heldInbox()
	j.refused()
	j.heldBase()
	j.night()
	j.location()
	j.restartDNS()
	j.restartNode()
	j.aside()
	j.asideDamaged()
	j.secondBase()
	j.restore()
	j.addName()
	j.buildFails()
	j.numbers()
	j.series()
	return j.p
}

// ---- facts -------------------------------------------------------------------------------------------------------------------

// fcFacts are the facts of one case. A key may stand more than once (a case that makes two requests of the admin), so every
// value is kept, and every reading of a key the step did not write is a finding.
type fcFacts struct {
	p    *problems
	name string
	vals map[string][]string
}

func fcReadFacts(l *labRun, p *problems, name string) fcFacts {
	f := fcFacts{p: p, name: name, vals: map[string][]string{}}
	for _, line := range strings.Split(l.d.read("adopt/"+name+"/facts.txt"), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			f.vals[k] = append(f.vals[k], v)
			// A hash that was not read is empty, and two empty ones would compare as an unchanged catalogue.
			if v == "" && strings.HasSuffix(k, "_tables") {
				f.add("%s is empty: the files of the node were not read", k)
			}
		}
	}
	return f
}

func (f fcFacts) add(format string, a ...any) { f.p.add(f.name, format, a...) }

func (f fcFacts) all(key string) []string {
	v := f.vals[key]
	if len(v) == 0 {
		f.add("the fact %s was not written", key)
	}
	return v
}

// get is the value written last.
func (f fcFacts) get(key string) string {
	if v := f.all(key); len(v) > 0 {
		return v[len(v)-1]
	}
	return ""
}

func (f fcFacts) want(key, want string) {
	if v := f.all(key); len(v) > 0 && v[len(v)-1] != want {
		f.add("%s is %q, want %q", key, v[len(v)-1], want)
	}
}

// num is a fact that is a number; a missing one and one that is not a number are findings, and ok is false.
func (f fcFacts) num(key string) (float64, bool) {
	v := f.all(key)
	if len(v) == 0 {
		return 0, false
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(v[len(v)-1]), 64)
	if err != nil {
		f.add("%s is %q, not a number", key, v[len(v)-1])
		return 0, false
	}
	return n, true
}

// between holds that the time of b comes at most max after that of a.
func (f fcFacts) between(a, b string, max float64) {
	x, ok1 := f.num(a)
	y, ok2 := f.num(b)
	if ok1 && ok2 && (y < x || y-x > max) {
		f.add("%s is %.0f s after %s, want from 0 to %.0f", b, y-x, a, max)
	}
}

func (f fcFacts) sha(key string) {
	if v := f.get(key); v != "" && (len(v) != 64 || strings.Trim(v, "0123456789abcdef") != "") {
		f.add("%s is %q, not a sha256", key, v)
	}
}

// ---- what the names answer ---------------------------------------------------------------------------------------------------

// fcValue is what a name of the kind answers: "before" with no catalogue, "after" with it, "added" with it once red has been
// put on the never-proxied list. blk is the customer's own rule and ok is never proxied, so neither ever changes.
func fcValue(state, kind string) string {
	switch {
	case kind == "blk":
		return adoptBlocked
	case kind == "ok" || state == "before":
		return adoptAllowed
	case kind != "red":
		return adoptBlocked
	case state == "after":
		return fcRedirect
	}
	return adoptAllowed
}

func fcAnswers(state string) string {
	out := make([]string, len(fcKinds))
	for i, k := range fcKinds {
		out[i] = k + ":" + fcValue(state, k)
	}
	return strings.Join(out, ",")
}

// fcName is the name of a kind that the night's `names` asks, as FC_NAMES of firstcatlib.sh has it. The blocked one stands
// below blk, because the customer's rule is *.blk.SUFFIX and a wildcard does not match its apex.
func fcName(kind string) string {
	if kind == "blk" {
		return "x.blk." + fcSuffix
	}
	return kind + "." + fcSuffix
}

// fcHost is the address of a node's DNS, the first of its addresses, which the night's words ask it at.
func fcHost(l *labRun, node string) string {
	a, _, _ := strings.Cut(l.m["ADDR_"+node], ",")
	return a
}

// ---- files of words ----------------------------------------------------------------------------------------------------------

func (j *fcJudge) text(c, file string) string { return j.l.d.read("adopt/" + c + "/" + file) }

func (j *fcJudge) lines(c, file string) []string {
	var out []string
	for _, l := range strings.Split(j.text(c, file), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (j *fcJudge) has(c, file, want string) {
	if !strings.Contains(j.text(c, file), want) {
		j.p.add(c, "%s does not say %q", file, want)
	}
}

// names holds what the word `names` of the night printed: "HOST NAME [ADDRESSES ]" for each name of each node.
func (j *fcJudge) names(c, file string, want map[string]string) {
	got := map[string]string{}
	for _, line := range j.lines(c, file) {
		if f := strings.SplitN(line, " ", 3); len(f) == 3 && strings.HasPrefix(f[2], "[") {
			got[f[0]+" "+f[1]] = strings.TrimSpace(strings.Trim(f[2], "[]"))
		}
	}
	for _, node := range adoptNodeNames {
		state, asked := want[node]
		if !asked {
			continue
		}
		for _, k := range fcKinds {
			name := fcName(k)
			if v, ok := got[fcHost(j.l, node)+" "+name]; !ok || v != fcValue(state, k) {
				j.p.add(c, "%s: %s of %s answered [%s], want %s", file, name, node, v, fcValue(state, k))
			}
		}
	}
}

func fcBoth(state string) map[string]string { return map[string]string{"node1": state, "node2": state} }

// see holds see.tsv under one label: what a client of each node is given of a name redirected to a location.
func (j *fcJudge) see(c, label, want string) {
	rows := j.l.d.rows("adopt/" + c + "/see.tsv")
	for _, node := range adoptNodeNames {
		var got []string
		asked, rcode := 0, ""
		for _, r := range rows {
			if len(r) != 9 || r[0] != label || r[1] != node {
				continue
			}
			t, ok := nfTries(&j.p, c, "see.tsv", r[2:])
			if !ok {
				continue
			}
			asked++
			rcode = t.rcode
			if t.listed > 0 && !slices.Contains(got, t.addr) {
				got = append(got, t.addr)
			}
		}
		if asked == 0 {
			j.p.add(c, "see.tsv has no row %q of %s", label, node)
		} else if rcode != "NOERROR" || !slices.Equal(got, []string{want}) {
			j.p.add(c, "%s: %s gave %s %v for the redirected name, want NOERROR [%s]", label, node, rcode, got, want)
		}
	}
}

// fcRows are the rows of the panel's nodes in a text: the lines of the word `nodes`, "slot|status|withdrawn|catalogue|applied|age".
func fcRows(lines []string, fields int) [][]string {
	var out [][]string
	for _, l := range lines {
		if f := strings.Split(l, "|"); len(f) == fields {
			out = append(out, f)
		}
	}
	return out
}

// fcListedBundles splits what the word `bundles_all` printed, its lines "kind|version|state|error_code", into the rows of
// the other kinds, whole, and the versions of the services rows, whose states the night moves.
func fcListedBundles(lines []string) (other, services []string) {
	for _, f := range fcRows(lines, 4) {
		if _, err := strconv.ParseUint(f[1], 10, 64); err != nil {
			continue
		}
		if f[0] == "services" {
			services = append(services, f[1])
		} else {
			other = append(other, strings.Join(f, "|"))
		}
	}
	slices.Sort(other)
	return other, services
}

// fcCurrent are the versions a text of the word `versions` shows as current: its lines "version|state".
func fcCurrent(lines []string) (current []string, versions int) {
	for _, f := range fcRows(lines, 2) {
		if _, err := strconv.ParseUint(f[0], 10, 64); err != nil {
			continue
		}
		versions++
		if f[1] == "current" {
			current = append(current, f[0])
		}
	}
	return current, versions
}

// fcAlerts are the open alerts of a text of the word `alerts`: its lines "kind|severity|count".
func fcAlerts(lines []string) []string {
	var out []string
	for _, f := range fcRows(lines, 3) {
		if _, err := strconv.Atoi(f[2]); err == nil {
			out = append(out, f[0])
		}
	}
	return out
}

// fcBundle says whether the word `bundles` lists a services bundle of the version in the state.
func fcBundle(lines []string, version, state string) bool {
	return slices.ContainsFunc(fcRows(lines, 4), func(f []string) bool {
		return f[0] == "services" && (version == "" || f[1] == version) && f[2] == state
	})
}

// fcDoctorRed are the rows of `ctrlz doctor` that failed: a mark of four columns, a blank, the row's name in 22.
func fcDoctorRed(lines []string) (red []string, ok map[string]bool) {
	ok = map[string]bool{}
	for _, l := range lines {
		mark := ""
		switch {
		case strings.HasPrefix(l, "ok   "):
			mark = "ok"
		case strings.HasPrefix(l, "FAIL "):
			mark = "FAIL"
		default:
			continue
		}
		name := strings.TrimSpace(l[5:min(len(l), 27)])
		if mark == "FAIL" {
			red = append(red, name)
		} else {
			ok[name] = true
		}
	}
	return red, ok
}

// ---- what every case owes ----------------------------------------------------------------------------------------------------

// states: the hold of D109 stands at the start and the end of every case, the panel's containers are healthy, the inbox holds
// no file, and the worker is the same one from case to case, save where a case stops Docker itself. From the night on both
// nodes are in the published DNS at the start and the end of every case: the night begins only so (section 4, step 1), and no
// case after it may take a node out. Before the night a node may still be in the stable period that follows its upgrade or
// the conversion (SC 8a.6), so it is not asked there.
func (j *fcJudge) states() {
	last, night := "", false
	for _, c := range fcStateCases {
		f := j.facts[c]
		night = night || c == "night"
		whens := []string{"start", "end"}
		if c == "convert" {
			whens = []string{"end"}
		}
		for _, w := range whens {
			f.want(w+"_hold_rights", "0")
			f.want(w+"_hold_classes", "6")
			f.want(w+"_hold_classes_on", "0")
			f.want(w+"_hold_inbox", "root:65532 750")
			if v := f.vals[w+"_unhealthy"]; len(v) > 0 {
				f.add("a service of the panel was not healthy at the %s: %s", w, strings.Join(v, ", "))
			}
			if c != "convert" {
				f.want(w+"_inbox_files", "0")
			}
			if night {
				for _, n := range adoptNodeNames {
					f.want(w+"_"+n+"_withdrawn", "f")
				}
			}
		}
		end := f.get("end_worker")
		if c != "convert" {
			start := f.get("start_worker")
			if last != "" && start != last {
				f.add("the worker is %q at the start and was %q at the end of the case before: it was restarted", start, last)
			}
			switch stops := slices.Contains(fcStopsDocker, c); {
			case stops && start == end:
				f.add("the worker is %q before and after: the panel's Docker was never stopped", start)
			case !stops && start != end:
				f.add("the worker was restarted: %q became %q", start, end)
			}
		}
		last = end
	}
}

// at: in the state `when` of the case the catalogue version cur is current ("-" for none), both nodes name it and both answer
// as the state says.
func (f fcFacts) at(when, cur, state string) {
	f.want(when+"_current", cur)
	for _, n := range adoptNodeNames {
		f.want(when+"_"+n+"_version", cur)
		f.want(when+"_"+n+"_answers", fcAnswers(state))
	}
}

// untouched: nothing reached a node between the two states: the catalogue's versions, what each node names and has applied, the
// files of its catalogue by their hash, and its answers.
func (f fcFacts) untouched(from, to string, keys ...string) {
	all := []string{"current"}
	for _, n := range adoptNodeNames {
		all = append(all, n+"_version", n+"_applied", n+"_tables", n+"_answers")
	}
	for _, k := range append(all, keys...) {
		a, b := f.get(from+"_"+k), f.get(to+"_"+k)
		if a != b {
			f.add("%s changed from %q to %q, and the case must leave the nodes as they were", k, a, b)
		}
	}
}

// version is the number of a catalogue version that a case made, which must be above the one before it.
func (f fcFacts) version(key, old string) string {
	v := f.get(key)
	n, err1 := strconv.ParseUint(v, 10, 64)
	o, err2 := strconv.ParseUint(old, 10, 64)
	if err1 != nil || (err2 == nil && n <= o) {
		f.add("%s is %q, not a version above %q", key, v, old)
	}
	return v
}

// cur are the versions the run made, read where each was made.
func (j *fcJudge) cur(c, key string) string {
	if v := j.facts[c].vals[key]; len(v) > 0 {
		return v[len(v)-1]
	}
	return "?" // the case that made it says so itself
}

// ---- the cases ---------------------------------------------------------------------------------------------------------------

func (j *fcJudge) xray() {
	if f := j.facts["xray"]; !slices.Contains([]string{"staged", "active"}, f.get("xray_import")) {
		f.add("the old panel did not take the xray bundle: %q", f.get("xray_import"))
	}
}

func (j *fcJudge) nodeRelease() {
	f := j.facts["node-release"]
	v, old := f.get("version"), f.get("node1_was")
	if v == "" || old == "" || v == old || f.get("node2_was") != old {
		f.add("the nodes ran %q and %q before and the release is %q: both must start from the one older build", old, f.get("node2_was"), v)
	}
	for _, n := range adoptNodeNames {
		f.want(n+"_upgrade_exit", "0")
		f.want(n+"_runs", v)
		f.get(n + "_bundle")
	}
}

func (j *fcJudge) profile() {
	f := j.facts["profile"]
	f.get("service")
	f.want("claim", "holds")
	judgeAdoptPolicy(&j.p, adoptCase{name: "profile"}, j.l.d.rows("adopt/profile/policy.tsv"))
}

// hold: all nine rights were there, so that the hold took something away, and all of it is in place.
func (j *fcJudge) hold() {
	f := j.facts["hold"]
	f.want("start_hold_rights", "9")
	f.want("end_hold_rights", "0")
	f.want("end_hold_classes", "6")
	f.want("end_hold_classes_on", "0")
	f.want("end_hold_inbox", "root:65532 750")
}

// fcHoldDrift is what `adopt prepare` lists as lacking when the hold of D109 and nothing else is in place: the nine column
// rights of cmd_hold in adopt-guest.sh, which are those of migration 0117. A tenth line is drift the lab would else accept
// unread, and the runbook has the operator read the list line by line before he accepts its hash.
var fcHoldDrift = []string{
	"ctrlz_admin | TABLE ctrlz.bundle_requests | action | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_requests | class | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_requests | created_by | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_requests | kind | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_requests | version | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_uploads | admin_id | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_uploads | sha256 | INSERT",
	"ctrlz_admin | TABLE ctrlz.bundle_uploads | size_bytes | INSERT",
	"ctrlz_admin | TABLE ctrlz.update_status | enabled | UPDATE",
}

// fcListedDrift are the rights the report of `adopt prepare` lists as lacking, from its trimmed lines.
func fcListedDrift(lines []string) []string {
	var out []string
	in := false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "rights a clean database gives and the live one lacks"):
			in = true
		case strings.HasPrefix(l, "drift sha256: "):
			in = false
		case in:
			out = append(out, l)
		}
	}
	return out
}

// convert: `adopt prepare` refuses the hold as drift and takes it once its hash is accepted.
func (j *fcJudge) convert() {
	f := j.facts["convert"]
	f.want("drift_exit", "9")
	j.has("convert", "drift.out", "drift_unaccepted")
	f.sha("drift_sha256")
	if got := fcListedDrift(j.lines("convert", "drift.out")); !slices.Equal(got, fcHoldDrift) {
		f.add("drift.out lists %q as lacking, want the nine rights of the hold and nothing else", got)
	}
	if id := f.get("catalog_keyid"); id != "" && (len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "") {
		f.add("catalog_keyid is %q, not a key id", id)
	}
	// The conversion carried the panel's list of offline signers: without the id in it the worker refuses every base.
	f.want("catalog_key_listed", "1")
	f.want("prepare_exit", "0")
	f.want("start_exit", "0")
	f.want("status_exit", "0")
	for _, b := range []string{"held", "first", "second", "buildfail", "wrong-key", "expired"} {
		f.sha("sha_" + b)
	}
}

func (j *fcJudge) backup() {
	j.facts["backup"].want("backup_exit", "0")
	if !slices.ContainsFunc(j.lines("backup", "backup.txt"), func(l string) bool {
		return strings.HasPrefix(l, "base ") && strings.Contains(l, "timeline")
	}) {
		j.p.add("backup", "backup.txt names no base backup")
	}
}

// dayReading: the reading "stop" of section 5 follows the exit configs and the saved Redirect, the day's counts hold what the
// test profile saved and no name, and with no catalogue the redirected name gets the site.
func (j *fcJudge) dayReading() {
	f := j.facts["day-reading"]
	if !strings.HasPrefix(f.get("rows"), "50|") {
		f.add("the never-proxied list holds %q rows, want the 50 of the seed", f.get("rows"))
	}
	for label, want := range map[string]string{"none": "0|1|0", "one": "0|1|1", "both": "0|1|2", "saved_configured": "1|1|2",
		"saved": "1|1|0", "back": "0|1|0"} {
		f.want("stop_"+label, want)
	}
	f.want("day_exit", "0")
	day := j.lines("day-reading", "day.txt")
	for _, l := range day {
		c := strings.Split(l, "|")
		if len(c) != 5 || strings.Trim(c[3]+c[4], "0123456789") != "" {
			f.add("day.txt holds a line that is not counts: %q", l)
		}
	}
	for _, saved := range []string{"service|block|-|", "default|redirect|ip|", "filter|government|-|"} {
		if !slices.ContainsFunc(day, func(l string) bool { return strings.HasPrefix(l, saved) }) {
			f.add("day.txt does not count %q, which the test profile saved", saved)
		}
	}
	j.see("day-reading", "day", adoptAllowed)
	f.at("start", "-", "before")
	f.at("end", "-", "before")
}

// heldInbox: a file in the closed inbox is read on every pass and keeps the ones behind it waiting, and the night's import
// refuses such an inbox. This is what section 3 and "A file already in the inbox" say and mark as unproven.
func (j *fcJudge) heldInbox() {
	f := j.facts["held-inbox"]
	reads, ok := f.num("refusals_wrong-key")
	if ok && reads < float64(fcHeldReadsMin) {
		f.add("the worker read the file it cannot remove %.0f times in two minutes, want at least %d", reads, fcHeldReadsMin)
	}
	f.want("refusals_expired", "0")
	for _, l := range j.lines("held-inbox", "refusals-wrong-key.log") {
		if !strings.Contains(l, "bundle refused") || !strings.Contains(l, "signature") {
			f.add("a refusal of the wrongly signed file does not say signature: %q", l)
		}
	}
	f.want("update_failed", "0")
	files := j.lines("held-inbox", "inbox-files.txt")
	for _, b := range []string{"wrong-key", "expired"} {
		sha := j.facts["convert"].get("sha_" + b)
		j.has("held-inbox", "inbox.txt", sha)
		if !slices.Contains(files, "UNKNOWN "+sha+".ctrlz") {
			f.add("inbox-files.txt does not name the %s file UNKNOWN", b)
		}
	}
	// The name the lab planted to hide the verdict beside it (fc_plant_name): both words show the escape as text, and no
	// control byte reaches root's terminal.
	if !slices.Contains(files, "UNKNOWN "+fcPlantedShown) {
		f.add("inbox-files.txt does not name the planted file UNKNOWN")
	}
	j.has("held-inbox", "inbox.txt", fcPlantedListed)
	// The two bundles and the planted name.
	f.want("inbox-aside_exit", "0")
	f.want("inbox_moved", "3")
	for _, file := range []string{"inbox.txt", "inbox-files.txt"} {
		if strings.ContainsFunc(j.text("held-inbox", file), func(r rune) bool { return r != '\n' && r != '\r' && unicode.IsControl(r) }) {
			f.add("%s holds a control character from a file's name", file)
		}
	}
	if f.get("import-closed_exit") == "0" {
		f.add("bundle import took a file into the closed inbox")
	}
	j.has("held-inbox", "import-closed.txt", "nothing was copied")
	f.at("start", "-", "before")
	f.untouched("start", "end", "failed", "held")
}

// refused: the host tool refuses both bad files with their reason and copies nothing, and put into the open inbox by hand they
// are refused by the worker, which writes no row of a bundle (section 4, step 5).
func (j *fcJudge) refused() {
	f := j.facts["refused"]
	for b, want := range map[string]struct{ tool, worker string }{
		"wrong-key": {"the signature, the dates or the version do not pass", "signature"},
		"expired":   {"the bundle has expired", "not_fresh"},
	} {
		for _, verb := range []string{"verify", "import"} {
			if f.get(verb+"-"+b+"_exit") == "0" {
				f.add("bundle %s passed the %s file", verb, b)
			}
			j.has("refused", verb+"-"+b+".txt", want.tool)
		}
		log := j.lines("refused", "refusals-"+b+".log")
		if !slices.ContainsFunc(log, func(l string) bool { return strings.Contains(l, "bundle refused") && strings.Contains(l, want.worker) }) {
			f.add("the worker's log does not refuse the %s file as %s", b, want.worker)
		}
	}
	f.want("inbox_after", "0")
	f.want("bundles_exit", "0")
	f.want("bundle_rows", "0")
	f.at("start", "-", "before")
	f.untouched("start", "end", "failed", "held")
}

// heldBase: a base that fails its own check is held, no version is made and the nodes get nothing.
func (j *fcJudge) heldBase() {
	f := j.facts["held-base"]
	f.want("import-held_exit", "0")
	j.has("held-base", "import-held.txt", "imported: in the inbox as "+j.facts["convert"].get("sha_held")+".ctrlz")
	f.get("held_revision")
	after := j.lines("held-base", "after.txt")
	if !fcBundle(after, "", "staged") {
		f.add("no services bundle is staged")
	}
	if !slices.ContainsFunc(after, func(l string) bool { return strings.HasPrefix(l, "base|held|") }) {
		f.add("the base is not held")
	}
	if _, n := fcCurrent(after); n != 0 {
		f.add("a catalogue version was made of a held base")
	}
	if slices.Contains(fcAlerts(after), "catalog_build_failed") {
		f.add("a build ran and failed for a base that is only held")
	}
	before, ok1 := f.num("start_held")
	now, ok2 := f.num("end_held")
	if ok1 && ok2 && now <= before {
		f.add("%.0f revisions are held after and %.0f before, want more", now, before)
	}
	f.at("start", "-", "before")
	f.untouched("start", "end", "failed")
}

// night: sections 2 and 4 of the runbook, step by step.
func (j *fcJudge) night() {
	f := j.facts["night"]
	sha := j.facts["convert"].get("sha_first")

	// The window's file, step 0 and step 1.
	f.want("verify_exit", "0")
	verify := j.lines("night", "verify.txt")
	version := ""
	for _, l := range verify {
		if c := strings.Fields(l); len(c) == 2 && c[0] == "version:" {
			version = c[1]
		}
	}
	j.has("night", "verify.txt", "kind:      services")
	// `bundle verify` also passes a services bundle signed by the panel's own online catalogue key: the key id is what tells
	// the offline key from that one (section 2, step 7).
	if id := j.facts["convert"].get("catalog_keyid"); !slices.Contains(verify, "signed by: "+id) {
		f.add("verify.txt does not say that the offline catalogue key %s alone signed the file", id)
	}
	if !slices.ContainsFunc(verify, func(l string) bool { return strings.HasPrefix(l, sha+"  ") }) || version == "" {
		f.add("verify.txt does not hold the hash of the release's first base and a version")
	}
	f.want("backup_exit", "0")
	before := j.lines("night", "before.txt")
	rows := fcRows(before, 6)
	if len(rows) != 2 {
		f.add("before the import the panel lists %d nodes, want 2", len(rows))
	}
	for _, r := range rows {
		if age, err := strconv.Atoi(r[5]); r[1] != "active" || r[2] != "f" || (r[3] != "" && r[3] != "0") || err != nil || age >= 60 {
			f.add("before the import a node reads %q, want active, not withdrawn, no catalogue and heard within 60 s", strings.Join(r, "|"))
		}
	}
	if _, n := fcCurrent(before); n != 0 {
		f.add("a catalogue version exists before the night's import")
	}
	f.want("stop_before", "0|1|0")

	// The limits of section 5.
	free, after := strings.Fields(f.get("disk_free")), strings.Fields(f.get("disk_free_after"))
	if len(free) != 2 || len(after) != 2 {
		f.add("the disk of the panel was not read before and after: %v and %v", free, after)
	} else {
		for i := range free {
			a, e1 := strconv.ParseFloat(free[i], 64)
			b, e2 := strconv.ParseFloat(after[i], 64)
			switch {
			case e1 != nil || e2 != nil:
				f.add("the disk of the panel reads %q and %q", free[i], after[i])
			case a < fcPanelFreeMin:
				f.add("the panel has %.0f bytes free before the import, and under 10 GB there is no night", a)
			case a-b > fcPanelFallMax:
				f.add("the import took %.0f bytes of the panel's disk, more than 1 GB", a-b)
			}
		}
	}
	if m, ok := f.num("memory_free"); ok && m < fcPanelMemoryMin {
		f.add("the panel has %.0f bytes of memory available, and under 2500 MB there is no night", m)
	}
	for _, n := range adoptNodeNames {
		if d, ok := f.num(n + "_disk_free"); ok && d < fcNodeFreeMin {
			f.add("%s has %.0f bytes free, and under 5 GB there is no night", n, d)
		}
		b, ok1 := f.num(n + "_dns_memory_before")
		a, ok2 := f.num(n + "_dns_memory_after")
		if ok1 && ok2 && a-b > fcDNSGrowthMax {
			f.add("ctrlz-dns of %s grew by %.0f bytes, more than 200 MB", n, a-b)
		}
	}

	// Steps 2 to 5a.
	j.names("night", "names-before.txt", fcBoth("before"))
	f.want("inbox_before_open", "0")
	red, ok := fcDoctorRed(j.lines("night", "doctor-open.txt"))
	if !ok["service directories"] || len(red) != 0 {
		f.add("with the inbox open doctor fails %v, want the row service directories good and none red", red)
	}
	f.want("import_exit", "0")
	j.has("night", "import.txt", "imported: in the inbox as "+sha+".ctrlz")
	// The admin container may write into the open inbox and the worker takes any signed bundle it finds there, so nothing is
	// left and nothing of another kind, and no other services version, came in while it was open.
	f.want("inbox_after_close", "0")
	// Listed twice: at the close, and at the end of the night, where an import that was still running then has written its row.
	otherWas, servicesWas := fcListedBundles(j.lines("night", "bundles-before.txt"))
	for _, file := range []string{"bundles-after.txt", "bundles-end.txt"} {
		otherIs, servicesIs := fcListedBundles(j.lines("night", file))
		if !slices.Equal(otherWas, otherIs) {
			f.add("the bundles of other kinds were %q before the inbox opened and are %q in %s", otherWas, otherIs, file)
		}
		came := slices.DeleteFunc(servicesIs, func(v string) bool { return slices.Contains(servicesWas, v) })
		if !slices.Equal(came, []string{version}) {
			f.add("the services bundles %q in %s came in while the inbox was open, want the night's %s alone", came, file, version)
		}
	}
	f.between("import_at", "current_at", fcBuildMax)
	f.between("import_at", "nodes_at", fcBothMax)
	if b, ok := f.num("build_s"); ok && b > fcBuildMax {
		f.add("the build took %.0f s, and after 10 minutes with no current version the night acts", b)
	}
	current := f.get("current")
	imported := j.lines("night", "after-import.txt")
	if !fcBundle(imported, version, "active") {
		f.add("the night's bundle %s is not active", version)
	}
	for _, source := range []string{"base", "own/government"} {
		if !slices.ContainsFunc(imported, func(l string) bool { return strings.HasPrefix(l, source+"|accepted|") }) {
			f.add("%s is not accepted", source)
		}
	}
	if c, _ := fcCurrent(imported); !slices.Equal(c, []string{current}) {
		f.add("the current versions after the import are %v, want %s alone", c, current)
	}
	f.want("health_exit", "0")
	f.want("second_rows", "0")
	// Step 1: the warning that a catalogue was missing is the one the runbook has the operator expect.
	if !slices.Contains(before, "catalog_missing") {
		f.add("before.txt does not name the compiler's alert catalog_missing, which the runbook says is open before the night")
	}

	// Step 6: the fallback first. The time between them is read from the client's series (series), since the panel writes a
	// node's row at most every 30 s.
	first := map[string]float64{}
	for _, r := range fcRows(j.lines("night", "rollout.tsv"), 6) {
		if at, err := strconv.ParseFloat(r[0], 64); err == nil && r[2] == current {
			if _, seen := first[r[1]]; !seen {
				first[r[1]] = at
			}
		}
	}
	a, ok1 := first["node1"]
	b, ok2 := first["node2"]
	if !ok1 || !ok2 {
		f.add("the panel never showed both nodes on version %s: %v", current, first)
	} else if a < b {
		f.add("the panel showed node1 on version %s before node2, the fallback of the pair", current)
	}

	// Steps 7 to 9.
	j.names("night", "names-after.txt", fcBoth("after"))
	baseline := fcAlerts(before)
	for _, w := range []string{"watch-1.txt", "watch-2.txt"} {
		j.names("night", w, fcBoth("after"))
		watch := j.lines("night", w)
		rows := fcRows(watch, 6)
		if len(rows) != 2 || rows[0][4] != rows[1][4] {
			f.add("%s: the two nodes have not applied the same: %v", w, rows)
		}
		for _, r := range rows {
			if age, err := strconv.Atoi(r[5]); r[1] != "active" || r[2] != "f" || r[3] != current || err != nil || age >= 60 {
				f.add("%s: a node reads %q, want active, not withdrawn, on version %s and heard within 60 s", w, strings.Join(r, "|"), current)
			}
		}
		if c, _ := fcCurrent(watch); !slices.Equal(c, []string{current}) {
			f.add("%s: the current versions are %v, want %s alone", w, c, current)
		}
		for _, k := range fcAlerts(watch) {
			if k != "catalog_filter_unavailable" && !slices.Contains(baseline, k) {
				f.add("%s: the alert %s is open and was not before the night", w, k)
			}
		}
	}
	probe := j.lines("night", "probe.txt")
	for _, n := range adoptNodeNames {
		asked, lost := -1, -1
		for _, l := range probe {
			if c := strings.Fields(l); len(c) == 3 && c[0] == n && strings.HasPrefix(c[1], "asked=") && strings.HasPrefix(c[2], "lost=") {
				asked, _ = strconv.Atoi(strings.TrimPrefix(c[1], "asked="))
				lost, _ = strconv.Atoi(strings.TrimPrefix(c[2], "lost="))
			}
		}
		if asked < fcProbeAsksMin || lost != 0 {
			f.add("the night's probe of %s asked %d and lost %d, want at least %d and none", n, asked, lost, fcProbeAsksMin)
		}
	}
	if red, _ := fcDoctorRed(j.lines("night", "doctor.txt")); !slices.Equal(red, []string{"service directories"}) {
		f.add("after the night doctor fails %v, want its one red row, service directories", red)
	}
	f.at("start", "-", "before")
	f.at("end", current, "after")
}

// location: with the catalogue on the nodes and no exit config on any, the location is in no node's bitmap, so the Redirect is
// a Bypass and the name gets the site (p4b-proxy 6.5); with the rule taken back the Default Rule acts on it.
func (j *fcJudge) location() {
	f := j.facts["location"]
	f.want("stop_saved", "1|1|0")
	j.see("location", "without", adoptAllowed)
	j.see("location", "off", fcRedirect)
	v := j.cur("night", "current")
	f.at("start", v, "after")
	f.at("end", v, "after")
}

// restarted: both nodes are on the same version before and after, and answer with the catalogue.
func (j *fcJudge) restarted(c string) fcFacts {
	f := j.facts[c]
	v := j.cur("night", "current")
	f.at("start", v, "after")
	f.at("end", v, "after")
	j.names(c, "names.txt", fcBoth("after"))
	return f
}

// away: the panel was off before the first node was restarted: the hub's port had answered a node, then no container of the
// project ran and the port answered no longer. A stopped Docker does not say this by itself: with live-restore it leaves every
// container running.
func (f fcFacts) away(restartAt string) {
	f.want("away_hub_before", "open")
	f.want("away_running", "0")
	f.want("away_hub", "closed")
	proven, ok1 := f.num("away_at")
	restarted, ok2 := f.num(restartAt)
	if ok1 && ok2 && proven > restarted {
		f.add("the panel was proven away at %.0f, after %s (%.0f)", proven, restartAt, restarted)
	}
}

// named: the panel named node2's version again, after its catalogue came back, as soon as a Heartbeat and the row's write allow.
func (f fcFacts) named() {
	if s, ok := f.num("panel_named_s"); ok && s > fcNamedMax {
		f.add("the panel named node2's version again %.0f s after the node answered by it, want at most %.0f", s, fcNamedMax)
	}
}

// restartDNS: ctrlz-dns of each node is restarted with the panel away. The series says how long each was silent.
func (j *fcJudge) restartDNS() {
	f := j.restarted("restart-dns")
	f.away("node2_restart_at")
	for _, n := range adoptNodeNames {
		f.num(n + "_restart_at")
		f.num(n + "_back_at")
	}
}

func (j *fcJudge) restartNode() {
	f := j.restarted("restart-node")
	f.away("node2_restart_at")
	f.between("node2_restart_at", "node2_back_at", nfRebootGap)
}

// aside: section 6. node2 answers as before the catalogue while node1 keeps it, still so after 15 minutes and after a new rule of
// the panel, which acts; the panel shows that node2 names no catalogue and withdraws nothing for it; a restart of the agent
// brings the catalogue back.
func (j *fcJudge) aside() {
	f := j.facts["aside"]
	v := j.cur("night", "current")
	f.at("start", v, "after")
	aside := map[string]string{"node1": "after", "node2": "before"}
	j.names("aside", "names-aside.txt", aside)
	for _, k := range []string{"sample_1_answers", "sample_2_answers", "sample_3_answers", "after_rule_answers"} {
		f.want(k, fcAnswers("before"))
	}
	from, ok1 := f.num("aside_at")
	to, ok2 := f.num("end_at")
	if ok1 && ok2 && to-from < fcAsideHold {
		f.add("the catalogue was aside for %.0f s, want at least %.0f", to-from, fcAsideHold)
	}
	f.num("aside_back_at")
	f.num("back_at")

	// The rule of the panel acts on both, and before it each node answers its own way: the Default Rule redirects where the
	// catalogue is.
	got := map[string][]string{}
	for _, r := range j.l.d.rows("adopt/aside/policy.tsv") {
		if len(r) == 5 {
			got[r[0]+" "+r[1]] = r[2:]
		}
	}
	for node, before := range map[string]string{"node1": fcRedirect, "node2": adoptAllowed} {
		if r := got[node+" before"]; len(r) != 3 || r[0] != "NOERROR" || r[1] != before {
			f.add("before the new rule %s answered %v, want NOERROR %s", node, r, before)
		}
		r := got[node+" after"]
		if len(r) != 3 || r[0] != "NOERROR" || r[1] != adoptBlocked {
			f.add("%s did not take the new rule: %v", node, r)
		} else if s, err := strconv.Atoi(r[2]); err != nil || s > adoptPolicyTake {
			f.add("%s took %q s to answer by the new rule, want at most %d", node, r[2], adoptPolicyTake)
		}
	}

	j.asideRows(v, from, to)
	if n := f.vals["node_lag_alert"]; len(n) > 0 {
		f.add("catalog_node_lag was open while the catalogue was aside (%s): the panel raises it only after %v", strings.Join(n, ", "),
			hubtel.CatalogLagAfter)
	}
	j.names("aside", "names-back.txt", fcBoth("after"))
	f.at("end", v, "after")
	f.named()
}

// asideRows: what the panel showed, from rows "now|node|version|heartbeat|applied_seq|withdrawn" read before, while and after
// node2's catalogue was aside. The restart of ctrlz-dns drops the version the agent had acknowledged, ctrlz-dns refuses the
// set it is then sent, and from then on the Heartbeat names none, which the row shows as soon as the hub writes it. node1 keeps
// the version. Failover reads no version, so no node is withdrawn or advertised again by it: both are advertised before, node1
// stays so, and node2 reads in every row what it read in the first.
func (j *fcJudge) asideRows(v string, from, to float64) {
	f := j.facts["aside"]
	seen, first := 0, ""
	// Without a row from before the aside, a node withdrawn in every row would read as one that never moved.
	early := map[string]bool{}
	for _, r := range fcRows(j.lines("aside", "rollout.tsv"), 6) {
		at, err := strconv.ParseFloat(r[0], 64)
		if err != nil {
			continue
		}
		if at < from+fcSlop {
			early[r[1]] = true
		}
		switch r[1] {
		case "node1":
			if r[2] != v {
				f.add("the panel showed node1 on version %q while node2's catalogue was aside, want %s", r[2], v)
			}
			if r[5] != "f" {
				f.add("node1 read dns_withdrawn %q in the case of node2's catalogue, want f", r[5])
			}
		case "node2":
			if at < from && r[5] != "f" {
				f.add("node2 read dns_withdrawn %q before the catalogue was set aside, want f", r[5])
			}
			if first == "" {
				first = r[5]
			}
			if r[5] != first {
				f.add("dns_withdrawn of node2 went from %q to %q while its catalogue was aside", first, r[5])
			}
			if at < from+fcNamedMax || at > to {
				continue // the row may not have been written yet, or the way back has begun
			}
			seen++
			if r[2] != "-" {
				f.add("the panel showed node2 on version %q while its catalogue was aside, want - (none)", r[2])
			}
		}
	}
	if seen < 3 {
		f.add("the panel's row of node2 was read %d times while the catalogue was aside, want 3", seen)
	}
	for _, n := range adoptNodeNames {
		if !early[n] {
			f.add("the panel's row of %s was not read before the catalogue was set aside", n)
		}
	}
}

// asideDamaged: with its stored tables damaged ctrlz-dns takes no catalogue, and the same way out leads back.
func (j *fcJudge) asideDamaged() {
	f := j.facts["aside-damaged"]
	v := j.cur("night", "current")
	f.at("start", v, "after")
	if n, ok := f.num("damaged_files"); ok && n < 1 {
		f.add("no stored table was damaged")
	}
	f.want("damaged_answers", fcAnswers("before"))
	f.want("aside_answers", fcAnswers("before"))
	f.num("damaged_at")
	f.num("back_at")
	f.at("end", v, "after")
	f.named()
}

// secondBase: a later base is held and accepted while node1 is cut from the panel: node2 takes it, node1 goes on with the
// first and takes the second when the cut ends.
func (j *fcJudge) secondBase() {
	f := j.facts["second-base"]
	v := j.cur("night", "current")
	f.at("start", v, "after")
	f.want("cut_dropped", "yes")
	f.want("import-second_exit", "0")
	j.has("second-base", "import-second.txt", "imported: in the inbox as "+j.facts["convert"].get("sha_second")+".ctrlz")
	f.get("held_revision")
	f.want("request_state", "done")
	new := f.version("new_version", v)
	f.want("second_rows", strconv.Itoa(basegen.SecondRows))
	f.want("node1_cut_answers", fcAnswers("after"))
	f.want("node1_cut_tables", f.get("start_node1_tables"))
	f.between("healed_at", "node1_caught_up_at", fcCatchUp)
	j.names("second-base", "names.txt", fcBoth("after"))
	f.at("end", new, "after")
	for _, n := range adoptNodeNames {
		if f.get("start_"+n+"_tables") == f.get("end_"+n+"_tables") {
			f.add("the files of %s's catalogue are the same after the second base as before it", n)
		}
	}
}

// restore: the first base comes back as a new version on both nodes.
func (j *fcJudge) restore() {
	f := j.facts["restore"]
	v := j.cur("second-base", "new_version")
	f.at("start", v, "after")
	f.want("request_state", "done")
	new := f.version("new_version", v)
	// The names answer the same under both bases, so the panel's rows say which one came back.
	f.want("second_rows", "0")
	j.names("restore", "names.txt", fcBoth("after"))
	f.at("end", new, "after")
}

// addName: C1 of section 6: a name put on the never-proxied list, and built at once, is no longer redirected.
func (j *fcJudge) addName() {
	f := j.facts["add-name"]
	v := j.cur("restore", "new_version")
	f.at("start", v, "after")
	if c := f.get("rebuild_code"); c != "202" && c != "409" {
		f.add("Build now was answered %q", c)
	}
	new := f.version("new_version", v)
	j.names("add-name", "names.txt", fcBoth("added"))
	f.at("end", new, "added")
}

// buildFails: an accepted base whose build fails a required line makes a failed version and its alert and changes no node
// (section 4, step 5), and the restore ends the alert.
func (j *fcJudge) buildFails() {
	f := j.facts["build-fails"]
	v := j.cur("add-name", "new_version")
	f.at("start", v, "added")
	f.want("import-buildfail_exit", "0")
	j.has("build-fails", "import-buildfail.txt", "imported: in the inbox as "+j.facts["convert"].get("sha_buildfail")+".ctrlz")
	f.get("held_revision")
	if s := f.all("request_state"); len(s) > 0 && !slices.Equal(s, []string{"failed", "done"}) {
		f.add("the accept and the restore ended as %v, want failed and done", s)
	}
	failed, ok1 := f.num("failed_before")
	now, ok2 := f.num("failed_after")
	if ok1 && ok2 && now != failed+1 {
		f.add("%.0f versions are failed after and %.0f before, want one more", now, failed)
	}
	if n, ok := f.num("build_failed_alerts"); ok && n < 1 {
		f.add("the failed build opened no alert")
	}
	j.has("build-fails", "alerts.txt", "catalog_build_failed")
	f.at("refused", v, "added")
	f.untouched("start", "refused")
	new := f.version("new_version", v)
	f.want("build_failed_alerts_after", "0")
	f.at("end", new, "added")
}

// numbers: step 13. Each figure is written, so that it can replace the expected one of section 5, and stays inside its limit.
// What is open at the end of the run is only what its acts explain: no offsite backup in the lab, the zones' root certificate,
// the filters with no data, the compiler's warning that a catalogue was missing, and the note that a catalogue was put back: the
// last release of the run is the restore of build-fails, and that alert stays until a release of another trigger (p6 6.6), so
// it must be there. A failover alert or another alert of the catalogue would be a fault that no case looked at.
func (j *fcJudge) numbers() {
	f := j.facts["numbers"]
	f.want("alerts_exit", "0")
	open := j.lines("numbers", "alerts.txt")
	explained := []string{"backup_no_offsite", "catalog_filter_unavailable", "catalog_restored", "compiler", "zone_ca_reissued"}
	kinds := fcAlerts(open)
	if !slices.Contains(kinds, "catalog_restored") {
		f.add("the run ends with a restore, and the alert catalog_restored is not open")
	}
	for _, k := range kinds {
		if !slices.Contains(explained, k) {
			f.add("the alert %s is open at the end of the run, and no act of the run explains it", k)
		}
	}
	// The lines of compiler_reasons beside them hold one field each.
	for _, l := range open {
		if !strings.Contains(l, "|") && l != "catalog_missing" {
			f.add("alerts.txt holds %q, want no compiler alert but catalog_missing", l)
		}
	}
	f.want("current", j.cur("build-fails", "new_version"))
	for _, k := range []string{"build_s", "night_build_s", "night_node_gap_s", "night_worker_memory_peak", "worker_memory_peak",
		"panel_ctrlz_bytes", "panel_free_bytes", "night_node1_dns_memory_before", "night_node2_dns_memory_before",
		"night_node1_dns_memory_after", "night_node2_dns_memory_after", "node1_dns_memory", "node2_dns_memory",
		"node1_catalog_bytes", "node2_catalog_bytes"} {
		n, ok := f.num(k)
		switch build := strings.HasSuffix(k, "build_s"); {
		case !ok:
		case build && (n < 0 || n > fcBuildMax):
			f.add("%s is %.0f s, want from 0 to the 10 minutes a night waits", k, n)
		case !build && n <= 0:
			f.add("%s is %.0f, not a measured figure", k, n)
		}
	}
	for _, n := range adoptNodeNames {
		b, ok1 := f.num("night_" + n + "_dns_memory_before")
		a, ok2 := f.num(n + "_dns_memory")
		if ok1 && ok2 && a-b > fcDNSGrowthMax {
			f.add("ctrlz-dns of %s ends %.0f bytes above its figure of before the night, more than 200 MB", n, a-b)
		}
	}
}

// ---- the client's series -----------------------------------------------------------------------------------------------------

type fcAsk struct {
	at            float64
	rcode, answer string
}

// fcPhase is what a node may answer from a moment on.
type fcPhase struct {
	from   float64
	states []string
}

// fcWindow is a restart that a step makes itself: a stream of the node may be silent in it, for at most silence.
type fcWindow struct {
	node              string
	from, to, silence float64
}

func (j *fcJudge) when(c, key string) float64 {
	v, _ := j.facts[c].num(key)
	return v
}

// windows: the restarts of the run. After each, the node is given the 15 s in which every answer of a node that is back must
// be right again (nfSettled).
func (j *fcJudge) windows() []fcWindow {
	w := func(node, c, from, to string, silence float64) fcWindow {
		return fcWindow{node: node, from: j.when(c, from) - fcSlop, to: j.when(c, to) + nfSettled, silence: silence}
	}
	return []fcWindow{
		w("node2", "restart-dns", "node2_restart_at", "node2_back_at", nfGap),
		w("node1", "restart-dns", "node1_restart_at", "node1_back_at", nfGap),
		w("node2", "restart-node", "node2_restart_at", "node2_back_at", nfRebootGap),
		w("node2", "aside", "aside_at", "aside_back_at", nfGap),
		w("node2", "aside", "end_at", "back_at", nfGap),
		w("node2", "aside-damaged", "damaged_at", "back_at", nfGap),
	}
}

// fcFirst is the first time the stream of one of the kinds of the node gave the state's answer from `from` on, or 0.
func fcFirst(series map[string][]fcAsk, node, state string, kinds []string, from float64) float64 {
	first := 0.0
	for _, proto := range adoptProtos {
		for _, k := range kinds {
			for _, a := range series[node+" "+proto+" "+k] {
				if a.at >= from && a.rcode == "NOERROR" && a.answer == fcValue(state, k) && (first == 0 || a.at < first) {
					first = a.at
				}
			}
		}
	}
	return first
}

func (j *fcJudge) read() map[string][]fcAsk {
	series := map[string][]fcAsk{}
	want := map[string]bool{}
	for _, n := range adoptNodeNames {
		for _, p := range adoptProtos {
			for _, k := range fcKinds {
				want[n+" "+p+" "+k] = true
			}
		}
	}
	strange := ""
	for _, r := range j.l.d.rows("adopt/run/dns.tsv") {
		if len(r) != 7 {
			j.p.add("series", "a row of dns.tsv has %d fields", len(r))
			return series
		}
		at, err := strconv.ParseFloat(r[0], 64)
		key := r[1] + " " + r[2] + " " + r[3]
		if err != nil || !want[key] {
			strange = fmt.Sprintf("%q at %q", key, r[0])
			continue
		}
		series[key] = append(series[key], fcAsk{at: at, rcode: r[5], answer: r[6]})
	}
	if strange != "" {
		j.p.add("series", "dns.tsv holds a row of no stream of the plan: %s", strange)
	}
	for _, s := range series {
		slices.SortFunc(s, func(a, b fcAsk) int {
			switch {
			case a.at < b.at:
				return -1
			case a.at > b.at:
				return 1
			}
			return 0
		})
	}
	return series
}

// series: one series of every node, protocol and kind runs from the end of `profile` to `numbers`. No question is lost outside
// a restart that a step makes, no restart silences a stream longer than it may, no name answers anything but what the node may
// at that moment, and on the night the fallback takes the catalogue first and the primary 60 to 120 s later.
func (j *fcJudge) series() {
	series := j.read()
	from, to := j.when("hold", "from"), j.when("numbers", "from")
	imported := j.when("night", "import_at")

	// The night: what each node answered first with the catalogue.
	moved := []string{"svc", "gov", "red"}
	first := map[string]float64{}
	for _, n := range adoptNodeNames {
		first[n] = fcFirst(series, n, "after", moved, imported-fcSkew)
		switch {
		case first[n] == 0:
			j.p.add("series", "%s never answered with the catalogue after the import", n)
		case first[n]-imported > fcBothMax+fcSkew:
			j.p.add("series", "%s answered with the catalogue %.0f s after the import, want at most %.0f", n, first[n]-imported, fcBothMax)
		}
	}
	if first["node1"] != 0 && first["node2"] != 0 {
		// A primary that was released 60 s after the fallback's heartbeat answers at least 60 s after the fallback did, less the
		// two samples; one released by the cap answers at most 120 s after the entry, plus its own fetch, for which a stream's
		// longest silence is allowed.
		if gap := first["node1"] - first["node2"]; gap < fcSoak-2*fcTick || gap > fcCap+adoptSilence {
			j.p.add("series", "node1 took the catalogue %.0f s after node2, want from %.0f to %.0f: the fallback first", gap, fcSoak-2*fcTick, fcCap+adoptSilence)
		}
	}

	added := j.when("add-name", "from")
	phases := map[string][]fcPhase{}
	for _, n := range adoptNodeNames {
		p := []fcPhase{{0, []string{"before"}}, {imported - fcSkew, []string{"before", "after"}}}
		if first[n] != 0 {
			p = append(p, fcPhase{first[n] + fcSlop, []string{"after"}})
		}
		if n == "node2" {
			p = append(p,
				fcPhase{j.when("aside", "aside_at") - fcSlop, []string{"before", "after"}},
				fcPhase{j.when("aside", "aside_at") + nfGap, []string{"before"}},
				fcPhase{j.when("aside", "end_at") - fcSlop, []string{"before", "after"}},
				fcPhase{j.when("aside", "back_at") + fcSlop, []string{"after"}},
				fcPhase{j.when("aside-damaged", "damaged_at") - fcSlop, []string{"before", "after"}},
				fcPhase{j.when("aside-damaged", "back_at") + fcSlop, []string{"after"}})
		}
		p = append(p, fcPhase{added, []string{"after", "added"}})
		// red answers the site again once a node has the version that holds the added name, within the build and the rollout.
		switch at := fcFirst(series, n, "added", []string{"red"}, added); {
		case at == 0 || at-added > fcBuildMax+fcNodesMax:
			j.p.add("series", "%s did not answer the added name with the site within %.0f s of the add", n, fcBuildMax+fcNodesMax)
		default:
			p = append(p, fcPhase{at + fcSlop, []string{"added"}})
		}
		slices.SortStableFunc(p, func(a, b fcPhase) int {
			switch {
			case a.from < b.from:
				return -1
			case a.from > b.from:
				return 1
			}
			return 0
		})
		phases[n] = p
	}

	windows := j.windows()
	for _, n := range adoptNodeNames {
		var lost, wrong, silent, never int
		var lostAt, wrongAt, silentAt, neverAt string
		note := func(count *int, example *string, format string, a ...any) {
			*count++
			if *example == "" {
				*example = fmt.Sprintf(format, a...)
			}
		}
		for _, proto := range adoptProtos {
			for _, kind := range fcKinds {
				key := n + " " + proto + " " + kind
				s := series[key]
				if len(s) == 0 {
					j.p.add("series", "%s was never asked", key)
					continue
				}
				if s[0].at > from+adoptSilence || s[len(s)-1].at < to-adoptSilence {
					j.p.add("series", "%s was asked from %.0f to %.0f, and the run went from %.0f to %.0f", key, s[0].at, s[len(s)-1].at, from, to)
				}
				lastAsk, lastRight := s[0].at, s[0].at
				var broke *fcWindow // the restart in which the stream has been silent since lastRight
				for _, a := range s {
					if a.at-lastAsk > adoptSilence {
						j.p.add("series", "%s was not asked for %.0f s after %.0f", key, a.at-lastAsk, lastAsk)
					}
					lastAsk = a.at
					if a.rcode == "FAIL" || a.rcode == "SERVFAIL" || a.rcode == "REFUSED" {
						i := slices.IndexFunc(windows, func(w fcWindow) bool { return w.node == n && a.at >= w.from && a.at <= w.to })
						if i < 0 {
							note(&lost, &lostAt, "%s at %.0f: %s", key, a.at, a.rcode)
						} else if broke == nil || windows[i].silence > broke.silence {
							broke = &windows[i]
						}
						continue
					}
					var allowed []string
					for _, ph := range phases[n] {
						if ph.from <= a.at {
							allowed = ph.states
						}
					}
					if a.rcode != "NOERROR" || !slices.ContainsFunc(allowed, func(state string) bool { return a.answer == fcValue(state, kind) }) {
						note(&wrong, &wrongAt, "%s at %.0f: %s %s, the node may answer %v", key, a.at, a.rcode, a.answer, allowed)
						continue
					}
					if broke != nil {
						if d := a.at - lastRight; d > broke.silence {
							note(&silent, &silentAt, "%s was silent %.0f s after %.0f, want at most %.0f", key, d, lastRight, broke.silence)
						}
						broke = nil
					}
					lastRight = a.at
				}
				if broke != nil {
					note(&never, &neverAt, "%s did not answer again after %.0f", key, lastRight)
				}
			}
		}
		for _, f := range []struct {
			n       int
			what    string
			example string
		}{
			{lost, "lost outside a restart", lostAt}, {wrong, "answered wrongly", wrongAt},
			{silent, "silent too long in a restart", silentAt}, {never, "silent to the end", neverAt},
		} {
			if f.n > 0 {
				j.p.add("series", "%s: %d questions or streams %s, the first: %s", n, f.n, f.what, f.example)
			}
		}
	}
}
