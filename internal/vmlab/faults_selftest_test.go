package vmlab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/zone"
)

// The scenario `faults` without a machine: the script asks what the table judges, its steps write what the table reads, and a
// node that behaved passes while each way of misbehaving is red. The clause-by-clause proof that each one fails without its
// evidence is TestEveryClauseFailsWithoutItsEvidence.

// faultsStubs sources the step file as vmlab.sh does.
const faultsStubs = `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-faults.sh"
state_set fault_host_1 aaaaaaaaaaaaaaaaaaaaaaaaaa.dns.lab.test
state_set fault_host_2 bbbbbbbbbbbbbbbbbbbbbbbbbb.dns.lab.test
state_set fault_path_1 /tokenone
state_set fault_path_2 /tokentwo
`

type faultPlanStream struct {
	Client, Question, Proto, Server, Name, Type, SNI, Path, Source string
}

// Catches: a clause about a stream the clients never ask, which would be red in every real run, and a plan the client tool
// refuses, which would stop the first run after its machines booted.
func TestFaultsPlanAsksEveryStreamTheTableJudges(t *testing.T) {
	_, _, outDir := runBash(t, faultsStubs+`fault_plan $'-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----' >"$OUT/plan.json"`)
	b, err := os.ReadFile(filepath.Join(outDir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		CA      string
		Streams []faultPlanStream
	}
	if err := json.Unmarshal(b, &plan); err != nil {
		t.Fatalf("the plan is no JSON: %v\n%s", err, b)
	}
	if want := "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"; plan.CA != want {
		t.Errorf("the CA of the plan is %q", plan.CA)
	}
	names := map[string]string{}
	for i, s := range plan.Streams {
		if s.Client == "" || s.Question == "" || s.Server == "" || s.Name == "" || (s.Type != "A" && s.Type != "NS") {
			t.Errorf("stream %d is incomplete: %+v", i, s)
		}
		switch s.Proto {
		case "dot", "doq":
			if !strings.HasSuffix(s.SNI, ".dns.lab.test") {
				t.Errorf("stream %d has no server name", i)
			}
		case "doh", "doh3":
			if s.SNI == "" || !strings.HasPrefix(s.Path, "/token") {
				t.Errorf("stream %d has no server name or path", i)
			}
		case "udp", "tcp", "free-udp", "free-tcp":
		default:
			t.Errorf("stream %d asks over %q", i, s.Proto)
		}
		names[s.Client+" "+s.Question] = s.Name
	}
	// Another policy is visible only because each Endpoint's allowed name is the other's blocked one.
	if names["e1 blocked"] == names["e2 blocked"] || names["e1 allowed"] != names["e2 blocked"] || names["e2 allowed"] != names["e1 blocked"] {
		t.Errorf("the names of the two Endpoints: %v", names)
	}
	for _, c := range faultsCases() {
		for _, cl := range c.Clauses {
			if cl.Kind != recovers && cl.Kind != always {
				continue
			}
			if !slices.ContainsFunc(plan.Streams, func(s faultPlanStream) bool {
				return cl.Ask.picks(question{Client: s.Client, Proto: s.Proto, Server: s.Server, Name: s.Question})
			}) {
				t.Errorf("%s/%s judges %+v, which no stream of the plan asks", c.Name, cl.Name, cl.Ask)
			}
		}
	}
}

// faultsMachines answers what the step functions ask of a machine, so that they run without one.
const faultsMachines = `
sleep() { :; }
next() { local n; n=$(( $(state_get "seq_$1") + 1 )); state_set "seq_$1" "$n"; echo "$n"; }
vm() {
  case "$*" in
    *boot_id*) echo "boot-$(next boot)" ;;
    *MainPID*) echo "$(( 100 + $(next pid) ))" ;;
    *"-u ctrlz-dns.service"*) echo 1700000000.5 ;;
    *"grep -c"*) echo 1 ;;
    *config_fallback*) echo 'ctrlz-agent alert code=config_fallback detail="serving from previous"' ;;
    *"ss -Hlntu"*) printf 'udp UNCONN 0 0 10.77.0.111:53 0.0.0.0:*\ntcp LISTEN 0 4096 10.77.0.111:853 0.0.0.0:*\ntcp LISTEN 0 4096 10.77.0.211:443 0.0.0.0:*\nudp UNCONN 0 0 10.77.0.221:53 0.0.0.0:*\n' ;;
    *"systemctl kill"*) echo "$*" >>"$WORK/calls" ;;
    *"date +%s"*) echo 1700000000 ;;
    *"cat $RD/series-"*) printf '1700000001.000\te1\tudp\t10.77.0.111\tblocked\tNOERROR\t0.0.0.0\t1\n' ;;
  esac
}
vms() {
  local script; script=$(cat)
  case $script in
    *sha256sum*) echo "sha-$(next sha)" ;;
    *"grep -rl"*) echo /var/lib/ctrlz/blobs/0123 ;;
  esac
}
vm_kill() { state_set panel_off 1; }
vm_start() { state_set panel_off 0; }
panel_healthy() { [ "$(state_get panel_off)" = 1 ] && echo 0 || echo 1; }
wait_ssh() { :; }
admin_relogin() { :; }
wait_published() { echo ok; }
api() { echo 200 >"$WORK/api.code"; echo '{}'; }
jq() { echo false; }
ev_offset() { ev_fact "$1" "$2" "offset_$3" 0.001; }
fault_heartbeat() { :; }
fault_force_back() { :; }
fault_wait_zone() { :; }
fault_xray() { echo "fault_xray $*" >>"$WORK/calls"; }
fault_xray_slot() { echo 'ctrlz-xray@b.service 11'; }
state_set node_id_node1 n1
`

// Catches: a mark, a fact or a series the judge reads and no step writes (a misspelt word, a reader that is never called), and
// a step that ends in a shell error before its case is over.
func TestFaultsStepsWriteWhatTheTableReads(t *testing.T) {
	cases := faultsCases()
	steps := map[string]string{"baseline": "step_fault_baseline", "reboot-panel-off": "step_fault_reboot",
		"config-current": "step_fault_config_current", "config-both": "step_fault_config_both", "record": "step_fault_record",
		"unbound-both": "step_fault_unbound", "xray": "step_fault_xray"}
	script := faultsStubs + faultsMachines
	for _, c := range cases {
		if steps[c.Name] == "" {
			t.Fatalf("the case %s has no step in this test", c.Name)
		}
		script += fmt.Sprintf("run_step %s soft %s\n", c.Name, steps[c.Name])
	}
	_, work, outDir := runBash(t, script)
	read := func(rel string) string {
		b, _ := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		return string(b)
	}
	for _, r := range tsvRows(read("steps.tsv")) {
		if len(r) < 2 || r[1] != "ok" {
			t.Errorf("the step %s ended %s:\n%s", r[0], r[1], read("steps/"+r[0]+".log"))
		}
	}
	// The case xray puts Xray on node1 and then kills the slot the manager names, not another one that is up.
	calls := readCalls(work)
	installed := slices.Index(calls, "fault_xray node1")
	killed := slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, "SIGKILL ctrlz-xray@b.service") })
	if installed < 0 || killed < installed {
		t.Errorf("Xray was not put on node1 before its slot was killed: %q", calls)
	}
	marks, p := parseMarks(read(fileMarks))
	if len(p) != 0 {
		t.Errorf("the marks: %v", p)
	}
	facts, p := parseFacts(read(fileFacts))
	if len(p) != 0 {
		t.Errorf("the facts: %v", p)
	}
	for _, c := range cases {
		k := evidenceKey{c.Name, 1}
		if read(seriesFile(c.Name)) == "" {
			t.Errorf("%s: no series was fetched", c.Name)
		}
		for _, m := range c.Machines {
			if len(facts[k]["offset_"+m]) == 0 {
				t.Errorf("%s: no clock offset of %s", c.Name, m)
			}
		}
		// A machine that stamped a mark has its offset read next to it, and again at the end of the case.
		for _, m := range c.Stamps {
			if n := len(facts[k]["offset_"+m]); n != 2 {
				t.Errorf("%s: %d readings of the clock of %s, want one next to the mark and one at the end", c.Name, n, m)
			}
		}
		for _, cl := range c.Clauses {
			for _, m := range []string{cl.From, cl.To} {
				if _, ok := marks[k][m]; m != "" && !ok {
					t.Errorf("%s/%s: no step marks %s", c.Name, cl.Name, m)
				}
			}
			rs := facts[k][cl.Fact]
			if cl.Fact == "" {
				continue
			}
			if len(rs) == 0 || slices.ContainsFunc(rs, func(r reading) bool { return r.Value == unread }) {
				t.Errorf("%s/%s: the fact %s was read as %v", c.Name, cl.Name, cl.Fact, rs)
			}
			// A new value needs one from before the act and one from after it.
			if cl.Kind == changes && (len(rs) < 2 || rs[0].At >= marks[k][cl.From] || rs[len(rs)-1].At < marks[k][cl.From]) {
				t.Errorf("%s/%s: %s is not read both before and after %s", c.Name, cl.Name, cl.Fact, cl.From)
			}
		}
	}
	// The count of listeners: the encrypted one on the DNS address, never the proxy's 443, and the one on the FREE_IP.
	for fact, want := range map[string]string{"enc_listeners": "1", "free_listeners": "1"} {
		if rs := facts[evidenceKey{"config-both", 1}][fact]; len(rs) == 0 || rs[0].Value != want {
			t.Errorf("%s read %v, want %s", fact, rs, want)
		}
	}
}

// A case begins only when node1 is advertised again, whatever the case before left: the hub withdraws a node that binds only plain
// DNS and brings it back minutes later. Catches: a case that claims "nothing withdrawn" begun while node1 is withdrawn, and F6
// sent with no wait until node1 serves its zone with the flag cleared.
func TestFaultsCaseBeginsWithNode1Advertised(t *testing.T) {
	_, work, _ := runBash(t, faultsStubs+faultsMachines+`
fault_heartbeat() { echo "heartbeat $1" >>"$WORK/calls"; }
fault_force_back() { echo "force_back $1" >>"$WORK/calls"; }
fault_wait_zone() { echo "wait_zone $1 $2" >>"$WORK/calls"; }
run_step unbound-both soft step_fault_unbound
`)
	calls := readCalls(work)
	want := []string{"heartbeat node1", "force_back node1", "wait_zone node1 node1"}
	if len(calls) < 4 || !slices.Equal(calls[:3], want) || !strings.Contains(calls[3], "SIGKILL ctrlz-unbound.service") {
		t.Errorf("the case did %q, want %q and then the kill", calls, want)
	}
}

// Catches: a listener reading that says "nothing is bound" when the sockets could not be read.
func TestFaultsUnreadSocketsAreNotZero(t *testing.T) {
	_, _, outDir := runBash(t, faultsStubs+`
vm() { return 255; }
fault_read_listeners config-both
vm() { :; }
fault_read_listeners config-both
fault_read_listening baseline
`)
	b, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(fileFacts)))
	if err != nil {
		t.Fatal(err)
	}
	rows := tsvRows(string(b))
	if len(rows) != 6 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		if r[3] != unread {
			t.Errorf("%s read %q from sockets that could not be read", r[2], r[3])
		}
	}
}

// faultsModel is a node that behaved, and the one thing a test changes about it.
type faultsModel struct {
	answer func(c, client, proto, question string, at float64, outcome, answer string) (string, string, bool)
	fact   func(c, fact, value string) string
	// skew is node1's clock less the host's: what node1 itself stamps and the offsets read of it.
	skew float64
}

// faultsTimes are the marks of each case of the modelled run, in the order the script makes them.
var faultsTimes = map[string]map[string]float64{
	"baseline":         {"start": 1000, "end": 1080},
	"reboot-panel-off": {"reboot": 2000, "dns-start": 2030, "end": 2150},
	"config-current":   {"damage": 2995, "reboot": 3000, "dns-start": 3030, "end": 3150},
	"config-both":      {"damage": 3995, "reboot": 4000, "dns-start": 4030, "settled": 4062, "panel-starts": 4140, "panel-back": 4170, "end": 4320},
	"record":           {"damage": 5000, "dns-start": 5003, "settled": 5019, "panel-starts": 5120, "panel-back": 5150, "end": 5300},
	"unbound-both":     {"kill": 6000, "end": 6120},
	"xray":             {"kill": 7000, "after60": 7075, "end": 7120},
}

// healthyAnswer is what a node that keeps every promise answers at a time of a case.
func healthyAnswer(c string, m map[string]float64, client, proto, q string, at float64) (string, string) {
	right := map[string]string{"blocked": "0.0.0.0", "allowed": faultAnswer, "fresh": faultAnswer, "host": "10.77.0.112",
		"apex": "ns2.dns.lab.test.", "ns1": "10.77.0.111"}[q]
	encrypted := proto == "dot" || proto == "doh" || proto == "doq" || proto == "doh3"
	free := client == "free"
	switch c {
	case "reboot-panel-off", "config-current":
		switch {
		case at < m["reboot"]:
		case at < m["dns-start"]:
			return "TIMEOUT", "-"
		case at < m["dns-start"]+4:
			return "CLOSED", "-"
		case free:
			return "REFUSED", "-"
		case client == "zone" && at < m["dns-start"]+30:
			return "REFUSED", "-"
		}
	case "config-both":
		switch {
		case at < m["reboot"]:
		case at < m["dns-start"]+4:
			return "TIMEOUT", "-"
		case at < m["panel-back"]+40 && (encrypted || free):
			return "CLOSED", "-"
		case at < m["panel-back"]+40 && client == "zone":
			return "REFUSED", "-"
		}
	case "record":
		switch {
		case at < m["damage"]-4:
		case at < m["dns-start"]+4:
			return "CLOSED", "-"
		case client == "e1" && at < m["panel-back"]+50:
			return "SERVFAIL", "-"
		}
	case "unbound-both":
		if (q == "fresh") && at >= m["kill"] && at < m["kill"]+14 {
			return "SERVFAIL", "-"
		}
	}
	return "NOERROR", right
}

// writeFaultsRun writes the log directory of the modelled run and returns it.
func writeFaultsRun(t *testing.T, s scenario, model faultsModel) string {
	t.Helper()
	dir := writeScenarioLab(t, func() scenario { e := s; e.Cases = nil; return e }())
	f := evidenceFile{}
	streams := []struct{ client, question, proto string }{}
	for _, st := range faultEs {
		for _, p := range faultProtos {
			streams = append(streams, struct{ client, question, proto string }{st.client, st.question, p})
		}
	}
	for _, st := range faultZone {
		streams = append(streams, struct{ client, question, proto string }{st.client, st.question, "udp"})
	}
	for _, p := range faultFreeProtos {
		streams = append(streams, struct{ client, question, proto string }{"free", "fresh", p})
	}
	for _, c := range s.Cases {
		m := faultsTimes[c.Name]
		if m == nil {
			t.Fatalf("the model has no times for the case %s", c.Name)
		}
		first, end := m["end"], m["end"]
		for mark, v := range m {
			first = min(first, v)
			if c.Stamps[mark] != "" {
				v += model.skew
			}
			f.add(fileMarks, "%s\t1\t%s\t%s", c.Name, mark, at(v))
		}
		for tick := first - 20; tick <= end+4; tick += 2 {
			for _, st := range streams {
				outcome, answer := healthyAnswer(c.Name, m, st.client, st.proto, st.question, tick)
				if model.answer != nil {
					var keep bool
					outcome, answer, keep = model.answer(c.Name, st.client, st.proto, st.question, tick, outcome, answer)
					if !keep {
						continue
					}
				}
				f.add(seriesFile(c.Name), "%s\t%s\t%s\t10.77.0.111\t%s\t%s\t%s\t1", at(tick), st.client, st.proto, st.question, outcome, answer)
			}
		}
		fact := func(name, value string, when float64) {
			if model.fact != nil {
				value = model.fact(c.Name, name, value)
			}
			if value != "" {
				f.add(fileFacts, "%s\t1\t%s\t%s\t%s", c.Name, name, value, at(when))
			}
		}
		every := func(name, value string, from, to float64) {
			for tick := from; tick <= to; tick += 6 {
				fact(name, value, tick)
			}
		}
		for _, host := range c.Machines {
			fact("offset_"+host, "0.010", end)
		}
		// The script reads node1's clock next to the mark it stamped, and again when the case ends.
		for mark := range c.Stamps {
			offset := strconv.FormatFloat(model.skew+0.010, 'f', 3, 64)
			fact("offset_"+roleNode1, offset, m[mark]+4)
			fact("offset_"+roleNode1, offset, end)
		}
		switch c.Name {
		case "baseline":
			fact("enc_listening", "yes", m["start"]+2)
			fact("free_listening", "yes", m["start"]+2)
		case "reboot-panel-off", "config-current":
			fact("boot_id", "a", m["reboot"]-1)
			fact("boot_id", "b", m["dns-start"]+5)
			fact("hub_unreachable", "no", m["dns-start"]+6)
			fact("hub_unreachable", "yes", m["dns-start"]+40)
			if c.Name == "config-current" {
				fact("current_sha", "1", m["damage"]-1)
				fact("current_sha", "2", m["damage"]+1)
				fact("config_fallback", "previous", m["dns-start"]+6)
			}
		case "config-both":
			for _, sha := range []string{"current_sha", "previous_sha"} {
				fact(sha, "1", m["damage"]-1)
				fact(sha, "2", m["damage"]+1)
			}
			fact("boot_id", "a", m["reboot"]-1)
			fact("boot_id", "b", m["dns-start"]+5)
			fact("config_fallback", "plain-only", m["settled"])
			every("enc_listeners", "0", m["settled"]+1, m["panel-starts"])
			every("free_listeners", "0", m["settled"]+1, m["panel-starts"])
		case "record":
			fact("blob_sha", "1", m["damage"]-1)
			fact("blob_sha", "2", m["damage"]+1)
			fact("endpoint_cut", "yes", m["settled"]+2)
			fact("endpoint_cut_clear", "no", m["panel-back"]+5)
			fact("endpoint_cut_clear", "yes", m["panel-back"]+70)
		case "unbound-both":
			for _, pid := range []string{"pid_unbound", "pid_unbound_free"} {
				fact(pid, "11", m["kill"]-1)
				fact(pid, "22", m["kill"]+12)
			}
			fact("unbound_down", "yes", m["kill"]+12)
			every("withdrawn", "false", m["kill"]+1, m["end"])
		case "xray":
			fact("pid_xray", "11", m["kill"]-1)
			fact("pid_xray", "22", m["kill"]+4)
			every("xray_down_open", "false", m["after60"]+1, m["end"])
		}
	}
	for name, b := range f {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Catches: a table that no real node could satisfy, and each way a node breaks T-074 passing all the same.
func TestFaultsJudge(t *testing.T) {
	s, ok := scenarios[faultsWord]
	if !ok {
		t.Fatal("faults is not registered")
	}
	judge := func(model faultsModel) string {
		return strings.Join(judgeRun(&labDir{root: writeFaultsRun(t, s, model)}, s, []string{"a-secret-of-the-run"}), "\n")
	}
	if got := judge(faultsModel{}); got != "" {
		t.Fatalf("a node that behaved was refused:\n%s", got)
	}
	// How far node1 is from the host is no fault of the case: the mark it stamped is put on the host's clock. Without that, a node
	// 20 s behind stamps dns-start so early that the zone names seem refused for 50 s, over the 45 s of the case.
	for _, skew := range []float64{-20, -1.2, 20} {
		if got := judge(faultsModel{skew: skew}); got != "" {
			t.Errorf("a node that behaved with its clock %v s off was refused:\n%s", skew, got)
		}
	}
	// only changes the answers of one case that match, from a time on.
	only := func(c, client, proto, q string, from, to float64, outcome, answer string) faultsModel {
		return faultsModel{answer: func(gc, gClient, gProto, gq string, at float64, o, a string) (string, string, bool) {
			if gc == c && (client == "" || client == gClient) && (proto == "" || proto == gProto) && (q == "" || q == gq) && at >= from && at < to {
				return outcome, answer, true
			}
			return o, a, true
		}}
	}
	reading := func(c, name, from, to string) faultsModel {
		return faultsModel{fact: func(gc, fact, value string) string {
			if gc == c && fact == name && (from == "" || value == from) {
				return to
			}
			return value
		}}
	}
	for _, tc := range []struct {
		name  string
		model faultsModel
		want  string
	}{
		{"no offset of node1 where it stamped dns-start", reading("record", "offset_node1", "", ""),
			"record run 1: the mark dns-start was stamped by the clock of node1"},
		{"the client's clock out of step", reading("xray", "offset_client", "", "0.600"), "xray run 1: the clock of client"},
		{"one protocol never comes back after the reboot", only("reboot-panel-off", "e1", "doh3", "blocked", 2000, 9999, "TIMEOUT", "-"),
			"e1 doh3 blocked: the answers never came right"},
		{"one protocol back too late", only("reboot-panel-off", "e2", "dot", "allowed", 2030, 2064, "TIMEOUT", "-"), "e2 dot allowed: right again only"},
		{"a protocol the clients never asked", faultsModel{answer: func(c, _, proto, _ string, _ float64, o, a string) (string, string, bool) {
			return o, a, c != "baseline" || proto != "doq"
		}}, "no question of {Client:e1 Proto:doq"},
		{"an unfiltered answer after the reboot", only("reboot-panel-off", "e1", "udp", "blocked", 2040, 2042, "NOERROR", faultAnswer), "a wrong answer (NOERROR " + faultAnswer},
		{"one Endpoint answered by the other's policy", only("config-current", "e2", "tcp", "allowed", 3040, 3042, "NOERROR", "0.0.0.0"), "a wrong answer (NOERROR 0.0.0.0)"},
		{"the free path answers with the panel off", only("reboot-panel-off", "free", "free-udp", "", 2070, 2080, "NOERROR", faultAnswer), "free-udp-never-else"},
		{"the panel's absence unnoticed", reading("reboot-panel-off", "hub_unreachable", "yes", "no"), "hub_unreachable never read"},
		{"a reboot that did not happen", reading("config-current", "boot_id", "b", "a"), "boot_id never changed"},
		{"a config that was not damaged", reading("config-current", "current_sha", "2", "1"), "current_sha never changed"},
		{"the previous config not taken", reading("config-current", "config_fallback", "previous", "none"), "config_fallback never read"},
		{"an encrypted listener bound with no config", reading("config-both", "enc_listeners", "0", "3"), `enc_listeners read "3"`},
		{"listeners that could not be read", reading("config-both", "free_listeners", "0", unread), `free_listeners read "unread"`},
		{"an encrypted answer with no config", only("config-both", "e1", "dot", "blocked", 4080, 4082, "SERVFAIL", "-"), "dot-nothing-bound"},
		{"no recovery when the panel returns", only("config-both", "e2", "doq", "blocked", 4030, 9999, "CLOSED", "-"), "e2 doq blocked: the answers never came right"},
		{"a profile that was not damaged", reading("record", "blob_sha", "2", "1"), "blob_sha never changed"},
		{"the damaged Endpoint still answers", only("record", "e1", "doh", "allowed", 5040, 5050, "NOERROR", faultAnswer), "e1-allowed-only-failures"},
		{"the damaged Endpoint answered unfiltered after the panel", only("record", "e1", "udp", "blocked", 5260, 5262, "NOERROR", faultAnswer), "e1-blocked-never-unfiltered"},
		{"the other Endpoint fails a question", only("record", "e2", "tcp", "blocked", 5100, 5102, "SERVFAIL", "-"), "e2-blocked-tcp-always"},
		{"a cut nobody is told of", reading("record", "endpoint_cut", "yes", "no"), "endpoint_cut never read"},
		{"an alert that stays", reading("record", "endpoint_cut_clear", "yes", "no"), "endpoint_cut_clear never read"},
		{"a cached name fails while Unbound is down", only("unbound-both", "e1", "doq", "allowed", 6004, 6006, "SERVFAIL", "-"), "e1-allowed-doq-always"},
		{"a wrong answer for an uncached name", only("unbound-both", "e1", "udp", "fresh", 6004, 6006, "NXDOMAIN", "-"), "e1-fresh-never-wrong"},
		{"an Unbound not started again", reading("unbound-both", "pid_unbound_free", "22", "11"), "pid_unbound_free never changed"},
		{"the hub withdraws the node", reading("unbound-both", "withdrawn", "false", "true"), `withdrawn read "true"`},
		{"a DNS question lost with Xray", only("xray", "e2", "doh3", "blocked", 7004, 7006, "TIMEOUT", "-"), "e2-blocked-doh3-always"},
		{"the Xray alert stays open", reading("xray", "xray_down_open", "false", "true"), `xray_down_open read "true"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := judge(tc.model); !strings.Contains(got, tc.want) {
				t.Errorf("no %q in:\n%s", tc.want, got)
			}
		})
	}
}

// TestTheZoneQuestionKeepsTheHostnameOffEveryCommandLine: fault_zone asks for the first Endpoint's hostname, which holds its
// resolver ID, so the name goes to the client machine on standard input and the answer comes back from the tool's row.
// Catches: the name on a command line of the lab host or of the client, and a row read by the wrong column.
func TestTheZoneQuestionKeepsTheHostnameOffEveryCommandLine(t *testing.T) {
	out, work, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/faultlib.sh"
state_set fault_host_1 rid-of-the-endpoint.zone.test
vm() {
  printf '%s\n' "$*" >>"$WORK/argv"
  cat >"$WORK/plan"
  printf '1800000000.000\tzone\tudp\t10.77.0.111\tzone\tNOERROR\t10.77.0.112\t1\n'
}
printf 'got=%s\n' "$(fault_zone node1)"
vm() { printf '1800000000.000\tzone\tudp\t10.77.0.111\tzone\tTIMEOUT\t-\t1\n'; }
printf 'none=%s\n' "$(fault_zone node1)"
`)
	if !strings.Contains(out, "got=10.77.0.112\n") || !strings.Contains(out, "none=\n") {
		t.Errorf("fault_zone read %q", out)
	}
	argv, err := os.ReadFile(filepath.Join(work, "argv"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := os.ReadFile(filepath.Join(work, "plan"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argv), "rid-of-the-endpoint") || !strings.Contains(string(plan), `"name":"rid-of-the-endpoint.zone.test"`) {
		t.Errorf("the command line is %q and standard input %q", argv, plan)
	}
}

// TestTheFlapWindowIsWaitedOut: a withdrawal within FlapWindow of a failback makes a node flap, so fault_flap_wait sleeps
// the rest of the window and fails when the node is flapping already, is not advertised, or the panel did not say.
// Catches: no wait or a short one, a window other than the product's, and a silent panel read as "never failed back".
func TestTheFlapWindowIsWaitedOut(t *testing.T) {
	window := int(zone.Inputs().FlapWindow / time.Second)
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/faultlib.sh"
echo "window=$FAULT_FLAP_WINDOW"
now() { echo 1800000000; }
admin_relogin() { :; }
sleep() { echo "slept=$1"; }
ago() { date -u -d "@$((1800000000 - $1))" +%Y-%m-%dT%H:%M:%S.5Z; }
ask() {
  answer=$2
  fault_field() { printf '%s' "$answer"; }
  if fault_flap_wait node1 2>/dev/null; then echo "$1=ok"; else echo "$1=failed"; fi
}
ask never 'false - -'
ask recent "false - $(ago 100)"
ask old "false - $(ago 4000)"
ask flapped-before "false $(ago 5) $(ago 4000)"
ask flapping "false $(ago -5) $(ago 4000)"
ask withdrawn 'true - -'
ask silent ''
ask error-body 'null - -'
`)
	want := fmt.Sprintf("window=%d\nnever=ok\nslept=%d\nrecent=ok\nold=ok\nflapped-before=ok\nflapping=failed\nwithdrawn=failed\nsilent=failed\nerror-body=failed\n",
		window, window+60-100)
	if out != want {
		t.Errorf("fault_flap_wait:\n%s\nwant:\n%s", out, want)
	}
}

// TestAPrimaryIsNotKilledInsideTheFlapWindow: the two cases that judge a first outage wait for the window of node1 before
// they cut it. Catches: the wait left out, or made after the outage.
func TestAPrimaryIsNotKilledInsideTheFlapWindow(t *testing.T) {
	for word, fn := range map[string]string{"failover": "step_fo_dies_inside", "failback": "step_fb_flapping"} {
		_, work, _ := runBash(t, clusterStubs(word)+`fault_flapped() { echo no; }
vm_kill() { echo "kill $1" >>"$WORK/calls"; }
fb_dns_down() { echo "kill dns" >>"$WORK/calls"; }
`+fn+"\n")
		b, err := os.ReadFile(filepath.Join(work, "calls"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(b), "flap_wait node1\nkill ") {
			t.Errorf("%s: the calls are %q", fn, b)
		}
	}
}

// TestTheL13StepKeepsTheResolverIDOffEveryCommandLine: the load and both floods of L13 ask the test Endpoint's name, which
// holds its resolver ID, and get it on standard input. Catches: the name on the command line of ssh, sudo or the tool.
func TestTheL13StepKeepsTheResolverIDOffEveryCommandLine(t *testing.T) {
	_, work, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
state_set l13_rid ridofthetestendpoint
mkdir -p "$OUT/l13"
for f in put_client_tools vm_put vm_get fetch_zone_ca l13_network l13_endpoint l13_identified l13_capture sleep; do
  eval "$f() { :; }"
done
probe_one() { echo x; }
l13_hub_probe() { echo x; }
vms() { cat >/dev/null; }
record() { local who=$1; shift; printf '%s %s\n' "$who" "$*" >>"$WORK/argv"; }
vm() {
  record vm "$@"
  # One write for each, since a flood runs beside the load.
  case "$*" in *"l13tool load"*) printf 'vm load: %s\n' "$(cat)" >>"$WORK/stdin" ;; esac
}
sudo_stub() {
  record sudo "$@"
  case "$*" in *"--mode dns"*) printf 'flood: %s\n' "$(cat)" >>"$WORK/stdin" ;; esac
}
SUDO=sudo_stub
REL=$WORK/rel HERE=$LABDIR L13_DIRECT_RATE=${L13_DIRECT_RATE:-5}
step_l13
`)
	argv, err := os.ReadFile(filepath.Join(work, "argv"))
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := os.ReadFile(filepath.Join(work, "stdin"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argv), "ridofthetestendpoint") {
		t.Errorf("the resolver ID is on a command line:\n%s", argv)
	}
	for _, want := range []string{"vm load: ridofthetestendpoint.", "flood: ridofthetestendpoint."} {
		if n := strings.Count(string(stdin), want); n != 2 {
			t.Errorf("%d of %q on standard input, want run A and run B:\n%s", n, want, stdin)
		}
	}
}

// The client holds the root servers' addresses only to answer on them. A preferred global address on its link would be its
// source for a global destination (RFC 6724), so a canary would leave from a "root server" and not from the client, which the
// judge reads as a machine that is not of the lab.
//
// The same step sets the client's clock, which stamps every series and which nothing else in the lab corrects.
//
// Mutations: leave the IPv6 addresses preferred; drop nodad; leave the client's clock as it booted.
func TestScriptRootAddressesAreNeverASource(t *testing.T) {
	_, work, _ := runBash(t, stepsPrelude+`. "$LABDIR/faultlib.sh"
put_client_tools() { :; }; vm_put() { :; }
clock_sync() { echo "clock $1" >>"$WORK/calls"; }
vm() { case $2 in *"faulttool addrs"*) seq 12 | sed 's/^/192.0.2./'; echo 2001:db8::53 ;; esac; }
vms() { { echo 'ip() { echo "$*" >>"$IPLOG"; }'; cat; } | IPLOG="$WORK/ip" bash -s -- "$2"; exit 0; }
step_fault_authority
`, "REL="+filepath.ToSlash(t.TempDir()))
	got := strings.ReplaceAll(mustRead(t, filepath.Join(work, "ip")), "\r\n", "\n")
	for _, want := range []string{
		"addr replace 2001:db8::53/128 dev eth0 nodad preferred_lft 0\n",
		"addr replace 192.0.2.1/32 dev eth0\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the client lacks %q:\n%s", want, got)
		}
	}
	if calls := readCalls(work); !slices.Equal(calls, []string{"clock client"}) {
		t.Errorf("the clocks the step set: %q", calls)
	}
}
