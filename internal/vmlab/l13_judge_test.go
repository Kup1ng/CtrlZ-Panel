package vmlab

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// ---- L13 end to end -----------------------------------------------------------------------------------------------

// l13Sources are the real resolvers of the case: .20 to .29 ask over UDP and retry over TCP, .30 asks over TCP only.
var l13Sources = func() []string {
	var out []string
	for i := 20; i <= 30; i++ {
		out = append(out, fmt.Sprintf("11.77.0.%d", i))
	}
	return out
}()

// l13Least are the fewest queries of each class a run must hold to prove anything: the load of the script less a fifth.
var l13Least = map[string]map[string]int{
	"a": {"endpoint": 10, "unknown-rid": 10, "apex-ns": 10, "ns1": 10, "ordinary": 1800},
	"b": {"endpoint": 10, "unknown-rid": 10, "apex-ns": 10, "ns1": 10, "ordinary": 18000, "direct": 6000},
}

// l13Floods are the spoofed floods and the lowest rate (packets a second) that is still "many times" the limit it aims at.
var l13Floods = []struct {
	label string
	rate  int
}{{"a", 1000}, {"b", 2000}, {"syn", 100}, {"doq", 50}, {"doh3", 50}}

// l13Rule matches a statement of nft that limits or keys by source. SC 8a.11 L13 (1): the node holds none.
var l13Rule = regexp.MustCompile(`\b(limit|meter|quota)\s|\bct count\b|\b(update|add) @|\bflags dynamic\b|\bsaddr\b.*\b(drop|reject)\b`)

func judgeL13Ruleset(ruleset string) []string {
	var p problems
	if !strings.Contains(ruleset, "table inet ctrlz_agent") {
		p.add("l13", "the node's ruleset holds no table of the agent, so it says nothing about the node's rules")
	}
	for _, l := range strings.Split(ruleset, "\n") {
		if l = strings.TrimSpace(l); l13Rule.MatchString(l) {
			p.add("l13", "the node holds a rate, quota or per-source rule: %s", l)
		}
	}
	return p
}

// judgeL13Load reads l13.tsv rows (run, class, source, UDP result, answer records, TCP result). A legitimate client is
// never dropped: every query ends in an answer, over UDP or, after a TC=1 with no records, over TCP. The names L13 exempts
// are answered over UDP itself. The truncated answers also show that the flood reached the limiter at all.
//
// One allowance: of the ordinary UDP queries of a run, one in l13LossIn may get no answer at all, and no source more than
// l13LossPerSource of them. Run 8 lost 10 of 22500, one a source, in one tick of the pace; the load tool, the flood and the node
// share the virtual CPUs of one CI machine, and nothing of that run says where those datagrams went.
//
// So the allowance holds only when the counter rows (l13/udp.tsv: run, before or after, InErrors, RcvbufErrors of node1) show
// that the node's kernel dropped none of the run's datagrams: a full socket buffer is the node dropping a client. The limiter
// answers TC=1 and drops nothing, but the node also has silent drops of its own (a full in-flight count, a reply the handler
// drops) that it counts nowhere a lab can read, which is why one source gets no more than a few: a node that sheds one client
// is still a finding. So is any other code, a lost TCP retry, a direct TCP query or an exempt name.
const (
	l13LossIn        = 1000
	l13LossPerSource = 2
)

func judgeL13Load(rows, udp [][]string) []string {
	var p problems
	inErrors := map[string]int{} // by "run before" and "run after"
	for _, r := range udp {
		if len(r) != 4 {
			continue
		}
		if n, err := strconv.Atoi(r[2]); err == nil {
			inErrors[r[0]+" "+r[1]] = n
		}
	}
	count := map[string]map[string]int{"a": {}, "b": {}}
	truncated := map[string]int{}
	sources := map[string]bool{}
	dropped, lost := map[string]int{}, map[string][][]string{}
	drop := func(kind string, r []string) {
		if dropped[kind]++; dropped[kind] <= 3 {
			p.add("l13", "a legitimate client was dropped, %s: %s", kind, strings.Join(r, " "))
		}
	}
	answered := func(rc string) bool { return rc == "NOERROR" || rc == "NXDOMAIN" }
	for _, r := range rows {
		if len(r) != 6 || count[r[0]] == nil {
			p.add("l13", "a row has %d fields or an unknown run, want 6 fields of run a or b", len(r))
			continue
		}
		run, class, udp, records, tcp := r[0], r[1], r[3], r[4], r[5]
		count[run][class]++
		switch class {
		case "endpoint", "unknown-rid", "apex-ns", "ns1":
			if udp != "NOERROR" || records == "0" {
				drop("a query that L13 exempts was not answered over UDP", r)
			}
		case "ordinary":
			if run == "b" {
				sources[r[2]] = true
			}
			switch {
			case udp == "TC" && records != "0":
				drop("a TC=1 answer carried records", r)
			case udp == "TC":
				truncated[run]++
				if !answered(tcp) {
					drop("the TCP retry after TC=1 got no answer", r)
				}
			case udp == "TIMEOUT":
				lost[run] = append(lost[run], r)
			case !answered(udp):
				drop("a UDP query got neither an answer nor TC=1", r)
			}
		case "direct":
			if !answered(tcp) {
				drop("a direct TCP query got no answer", r)
			}
		default:
			p.add("l13", "a row has the unknown class %q", class)
		}
	}
	for _, run := range []string{"a", "b"} {
		before, ok1 := inErrors[run+" before"]
		after, ok2 := inErrors[run+" after"]
		allowed := ok1 && ok2 && after == before
		switch {
		case !ok1 || !ok2:
			p.add("l13", "run %s has no UDP error counters of the node from before and after it, so nothing says where a lost datagram went", run)
		case after != before && len(lost[run]) > 0:
			p.add("l13", "run %s lost queries while the node's kernel dropped UDP datagrams (InErrors %d to %d)", run, before, after)
		}
		perSource := map[string]int{}
		for _, r := range lost[run] {
			perSource[r[2]]++
		}
		if len(lost[run]) > count[run]["ordinary"]/l13LossIn {
			allowed = false
		}
		for _, r := range lost[run] {
			if !allowed || perSource[r[2]] > l13LossPerSource {
				drop("a UDP query got neither an answer nor TC=1", r)
			}
		}
	}
	for kind, n := range dropped {
		if n > 3 {
			p.add("l13", "%d queries in all: %s", n, kind)
		}
	}
	for _, run := range []string{"a", "b"} {
		for class, least := range l13Least[run] {
			if got := count[run][class]; got < least {
				p.add("l13", "run %s holds %d %s queries, want %d: a load that never came proves nothing", run, got, class, least)
			}
		}
		if n := truncated[run]; n < 2 || n < count[run]["ordinary"]/10 {
			p.add("l13", "run %s had %d truncated answers of %d ordinary queries, want a tenth: the flood did not reach the limiter", run, n, count[run]["ordinary"])
		}
	}
	if len(sources) < 10 {
		p.add("l13", "run b came from %d sources, want 10: the prefix case needs several addresses", len(sources))
	}
	return p
}

// judgeL13Flood reads l13/spoof.tsv rows (label, packets a second, seconds, "sent=N failed=M").
func judgeL13Flood(rows [][]string) []string {
	var p problems
	seen := map[string]bool{}
	for _, r := range rows {
		if len(r) != 4 {
			p.add("l13", "a flood row has %d fields, want 4", len(r))
			continue
		}
		rate, err1 := strconv.Atoi(r[1])
		secs, err2 := strconv.Atoi(r[2])
		sent := -1
		if v, ok := strings.CutPrefix(r[3], "sent="); ok {
			sent, _ = strconv.Atoi(strings.Fields(v + " ")[0])
		}
		if err1 != nil || err2 != nil || sent < 0 {
			p.add("l13", "the flood row of %s cannot be read", r[0])
			continue
		}
		for _, f := range l13Floods {
			if f.label != r[0] {
				continue
			}
			seen[r[0]] = true
			if rate < f.rate || sent < rate*secs*8/10 {
				p.add("l13", "the %s flood sent %d packets at %d a second for %d s, want at least %d a second and four fifths sent", r[0], sent, rate, secs, f.rate)
			}
		}
	}
	for _, f := range l13Floods {
		if !seen[f.label] {
			p.add("l13", "no %s flood was sent", f.label)
		}
	}
	return p
}

// judgeL13Identified reads l13/identified.tsv rows (source, what myip.<zone> answered it). A source the node does not
// identify is refused for every ordinary name, so nothing after it would mean anything.
func judgeL13Identified(rows [][]string) []string {
	var p problems
	got := map[string]string{}
	for _, r := range rows {
		if len(r) == 2 {
			got[r[0]] = r[1]
		}
	}
	for _, s := range l13Sources {
		if got[s] != s {
			p.add("l13", "the test source %s was not identified by the node (myip answered %q)", s, got[s])
		}
	}
	return p
}

// judgeL13Accept reads l13/accept.tsv rows (who, protocol, rcode): while spoofed SYNs and QUIC Initials carried their
// addresses, the client and the hub's host opened DoT, DoH and DoQ.
func judgeL13Accept(rows [][]string) []string {
	var p problems
	n := map[string]int{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("l13", "an accept row has %d fields, want 3", len(r))
			continue
		}
		n[r[0]+" "+r[1]]++
		if r[2] != "NOERROR" {
			p.add("l13", "the %s's %s was not accepted during the spoofed handshakes (%s)", r[0], r[1], r[2])
		}
	}
	for _, who := range []string{"client", "hub"} {
		for _, proto := range []string{"dot", "doh", "doq"} {
			if got := n[who+" "+proto]; got < 3 {
				p.add("l13", "%d %s probes of the %s during the spoofed handshakes, want 3", got, proto, who)
			}
		}
	}
	return p
}

// goodL13Rows is a load that the judge accepts: nine of ten ordinary queries truncated and answered over TCP.
// goodL13UDP are the counters of a node whose kernel dropped nothing during either run.
const goodL13UDP = "a\tbefore\t7\t0\na\tafter\t7\t0\nb\tbefore\t7\t0\nb\tafter\t7\t0\n"

func goodL13Rows() string {
	var b strings.Builder
	for _, run := range []string{"a", "b"} {
		for i := 0; i < l13Least[run]["ordinary"]; i++ {
			src := "11.77.0.20"
			if run == "b" {
				src = l13Sources[i%10]
			}
			if i%10 == 9 {
				fmt.Fprintf(&b, "%s\tordinary\t%s\tNXDOMAIN\t0\t-\n", run, src)
			} else {
				fmt.Fprintf(&b, "%s\tordinary\t%s\tTC\t0\tNXDOMAIN\n", run, src)
			}
		}
		for i := 0; i < l13Least[run]["direct"]; i++ {
			fmt.Fprintf(&b, "%s\tdirect\t11.77.0.30\t-\t0\tNXDOMAIN\n", run)
		}
		for i := 0; i < 12; i++ {
			for _, class := range []string{"endpoint", "unknown-rid", "apex-ns", "ns1"} {
				fmt.Fprintf(&b, "%s\t%s\t11.77.0.20\tNOERROR\t1\t-\n", run, class)
			}
		}
	}
	return b.String()
}

// Catches: a judge that is content when nothing was ever truncated (the flood missed the node), and one that takes a single
// source for the prefix case.
func TestJudgeL13NeedsTheLimiterToBeMet(t *testing.T) {
	judge := func(load string) []string { return judgeL13Load(tsvRows(load), tsvRows(goodL13UDP)) }
	if got := judge(goodL13Rows()); len(got) != 0 {
		t.Fatalf("the good load was refused: %v", got)
	}
	calm := strings.ReplaceAll(goodL13Rows(), "\tTC\t0\tNXDOMAIN\n", "\tNXDOMAIN\t0\t-\n")
	if got := strings.Join(judge(calm), "\n"); !strings.Contains(got, "did not reach the limiter") {
		t.Errorf("a load with no truncated answer passed: %s", got)
	}
	one := strings.ReplaceAll(goodL13Rows(), "11.77.0.2", "11.77.0.1")
	if got := strings.Join(judge(one), "\n"); strings.Contains(got, "want 10") {
		t.Errorf("ten sources were refused: %s", got)
	}
	single := goodL13Rows()
	for _, s := range l13Sources[1:10] {
		single = strings.ReplaceAll(single, "ordinary\t"+s+"\t", "ordinary\t11.77.0.20\t")
	}
	if got := strings.Join(judge(single), "\n"); !strings.Contains(got, "came from 1 sources") {
		t.Errorf("a run b from one source passed: %s", got)
	}
}

// A few datagrams lost on a shared CI machine pass; more than one in l13LossIn, more than l13LossPerSource of one client, any
// loss while the node's kernel dropped datagrams, and a run without the node's counters do not. No other failure has an
// allowance. Mutations caught: no allowance; allow any number; no bound per source; take no counters, or missing ones, for
// quiet ones; allow a refusal.
func TestJudgeL13AllowsOnlyARareLostDatagram(t *testing.T) {
	n := l13Least["b"]["ordinary"]
	// lose takes k[i] truncated rows of run b of source i and ends each with `with`.
	lose := func(with, udp string, k ...int) []string {
		load := goodL13Rows()
		for i, times := range k {
			row := "b\tordinary\t" + l13Sources[i] + "\tTC\t0\tNXDOMAIN\n"
			if i == 9 { // the good load serves this source every time
				row = "b\tordinary\t" + l13Sources[i] + "\tNXDOMAIN\t0\t-\n"
			}
			if strings.Count(load, row) < times {
				t.Fatalf("the good load holds too few rows of source %d for this test", i)
			}
			load = strings.Replace(load, row, "b\tordinary\t"+l13Sources[i]+"\t"+with+"\t0\t-\n", times)
		}
		return judgeL13Load(tsvRows(load), tsvRows(udp))
	}
	spread := func(total int) []int { // over the ten sources, as evenly as it goes
		k := make([]int, 10)
		for i := range total {
			k[i%10]++
		}
		return k
	}
	if got := lose("TIMEOUT", goodL13UDP, spread(n/l13LossIn)...); len(got) != 0 {
		t.Errorf("%d lost of %d were refused: %v", n/l13LossIn, n, got)
	}
	if got := lose("TIMEOUT", goodL13UDP, spread(n/l13LossIn+1)...); len(got) == 0 {
		t.Errorf("%d lost of %d passed", n/l13LossIn+1, n)
	}
	if got := lose("TIMEOUT", goodL13UDP, l13LossPerSource+1); len(got) == 0 {
		t.Errorf("%d lost of one source passed", l13LossPerSource+1)
	}
	moved := strings.Replace(goodL13UDP, "b\tafter\t7", "b\tafter\t8", 1)
	if got := strings.Join(lose("TIMEOUT", moved, 1), "\n"); !strings.Contains(got, "InErrors 7 to 8") {
		t.Errorf("a loss while the node's kernel dropped datagrams passed: %s", got)
	}
	if got := lose("TIMEOUT", moved); len(got) != 0 {
		t.Errorf("a run that lost nothing was refused for the counter: %v", got)
	}
	for _, without := range []string{"b\tbefore\t7\t0\n", "b\tafter\t7\t0\n"} {
		got := strings.Join(lose("TIMEOUT", strings.Replace(goodL13UDP, without, "", 1), 1), "\n")
		if !strings.Contains(got, "no UDP error counters") || !strings.Contains(got, "neither an answer nor TC=1") {
			t.Errorf("a loss with the counters half recorded passed: %s", got)
		}
	}
	if got := lose("SERVFAIL", goodL13UDP, 1); len(got) != 1 {
		t.Errorf("one SERVFAIL: %v, want one finding", got)
	}
}

// The counters the judge reads are node1's own, taken from the Udp lines of /proc/net/snmp by the names of their first line.
func TestL13UDPErrorsReadsTheNodesCounters(t *testing.T) {
	snmp := filepath.ToSlash(filepath.Join(t.TempDir(), "snmp"))
	if err := os.WriteFile(snmp, []byte("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors\nUdp: 900 1 42 800 40\n"+
		"UdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors\nUdpLite: 0 0 0 0 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, outDir := runBash(t, stepsPrelude+`
vms() { [ "$1" = node1 ] || return 1; shift; sed "s#/proc/net/snmp#$SNMP#" | bash -s -- "$@"; }
l13_udp_errors a before
`, "SNMP="+snmp)
	if got, want := strings.ReplaceAll(mustRead(t, filepath.Join(outDir, filepath.FromSlash(fileL13UDP))), "\r", ""), "a\tbefore\t42\t40\n"; got != want {
		t.Errorf("the counters are recorded as %q, want %q", got, want)
	}
}
