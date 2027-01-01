package vmlab

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Every function below is a verdict: text in, a list of problems out, empty when the lab behaved. None touches a file or
// a machine.

// ---- steps ----------------------------------------------------------------------------------------------------------

// judgeSteps requires every step of the scenario once, ok, in the order of the script, and the run inside the scenario's
// budget. A step that the script skipped is a failure here: the harness never turns a part it could not run into a green.
func judgeSteps(steps []stepRow, order []string, budgetSeconds int64) []string {
	var p problems
	pos := map[string]int{}
	for i, s := range steps {
		if _, dup := pos[s.Name]; dup {
			p.add("steps", "%s appears twice", s.Name)
		}
		pos[s.Name] = i
		if s.End < s.Start {
			p.add("steps", "%s ends before it starts", s.Name)
		}
		if i > 0 && s.Start < steps[i-1].Start {
			p.add("steps", "%s starts before the step above it", s.Name)
		}
	}
	last := -1
	for _, name := range order {
		i, ok := pos[name]
		if !ok {
			p.add("steps", "the step %s was never run", name)
			continue
		}
		if i < last {
			p.add("steps", "the step %s ran out of its order", name)
		}
		last = i
		if st := steps[i].Status; st != "ok" {
			p.add("steps", "the step %s ended %q", name, st)
		}
	}
	if len(steps) > 0 {
		first, end := steps[0].Start, steps[0].End
		for _, s := range steps {
			end = max(end, s.End)
		}
		if end-first > budgetSeconds {
			p.add("steps", "the run took %d minutes, the budget is %d", (end-first)/60, budgetSeconds/60)
		}
	}
	return p
}

// ---- no egress (11.5) ----------------------------------------------------------------------------------------------

// egressRule is one line of allow.tsv: a destination the lab configuration gave a node on purpose (a configured
// upstream, an Xray outbound). The script writes it from the same variables that configure the node, so the rule and the
// configuration cannot drift.
type egressRule struct {
	Role  string
	Proto string
	Port  int
	Dst   netip.Addr
}

// parseAllow reads outside/allow.tsv. Only a node has a row (the panel with its sources cut and the client have no
// allowed destination at all, 11.5), and a row is one address and one port: a range or a wildcard would let the test pass
// by allowing what it exists to find.
func parseAllow(text string) ([]egressRule, []string) {
	var out []egressRule
	var p problems
	for _, r := range tsvRows(text) {
		if len(r) != 4 {
			p.add("allow", "a row has %d fields, want role, proto, port, address", len(r))
			continue
		}
		role, proto := r[0], strings.ToLower(r[1])
		port, err := strconv.Atoi(r[2])
		a, aerr := netip.ParseAddr(r[3])
		switch {
		case !isNodeRole(role):
			p.add("allow", "a destination is allowed for %q, and only a node may have one", role)
		case proto != "tcp" && proto != "udp":
			p.add("allow", "protocol %q is not tcp or udp", proto)
		case err != nil || port < 1 || port > 65535:
			p.add("allow", "port %q is not one port", r[2])
		case aerr != nil || a.IsUnspecified() || a.IsMulticast():
			p.add("allow", "%q is not one unicast address", r[3])
		default:
			out = append(out, egressRule{Role: role, Proto: proto, Port: port, Dst: a.Unmap()})
		}
	}
	return out, p
}

// canary destinations: documentation addresses (RFC 5737 and RFC 3849) no real network routes. The client sends one packet
// to each at the start and the end of the run, so a log that is empty because the capture died fails instead of passing.
var (
	canaryDst4 = netip.MustParseAddr("192.0.2.1")
	canaryDst6 = netip.MustParseAddr("2001:db8::1")
)

func isCanary(d dropRec) bool { return d.Dst == canaryDst4 || d.Dst == canaryDst6 }

// judgeNoEgress is the table of 11.5. recs are the packets the outside link logged, roles map each lab address to its
// machine, roots are the addresses of the root hints. A record before the window opened (the boot of the machines, whose
// base image has its own timers) or after it closed (their power-off) is not judged; the canaries are, see judgeCanaries. Only the
// client's packet to a canary address is exempt: the same destination from the panel or a node is a packet outside the table
// (P6O15-r1-5).
//
// canary is the machine that sends the canaries: the client, or the panel of a run with no client, whose exemption is then the
// two canary ports alone, so that nothing else of the panel is excused by its destination.
//
// The table, as code: the panel with all sources cut may send nothing to any address that is not a lab machine; the client
// likewise; a node may send TCP or UDP 53 to a root hint (the live-root test, T-357) and to a glue address of the root zone it
// was given (its own recursion, which asks the servers of the TLDs after the root), and may reach the addresses its
// configuration names. Anything else is a packet the product let out.
//
// Of the packets of one machine to one protocol and port, the first egressShown are written out and then their count: a run
// with thousands of one kind must not bury the few of another.
func judgeNoEgress(recs []dropRec, roles map[netip.Addr]string, allow []egressRule, roots, glue []netip.Addr, from, to float64, canary string) []string {
	var p problems
	rootSet := map[netip.Addr]bool{}
	for _, a := range roots {
		rootSet[a] = true
	}
	hasNode := false
	for _, r := range roles {
		hasNode = hasNode || isNodeRole(r)
	}
	if n := countV4(roots); hasNode && n < 13 {
		p.add("egress", "the root hints hold %d IPv4 addresses, a real file holds 13: the table would allow too little to mean anything", n)
	}
	glueSet := map[netip.Addr]bool{}
	for _, a := range glue {
		glueSet[a] = true
	}
	found := map[string]int{}
	for _, d := range recs {
		exempt := isCanary(d) && roles[d.Src] == canary && (canary == roleClient || d.Proto == "udp" && (d.Port == 9 || d.Port == 10))
		if d.At < from || d.At > to || exempt {
			continue
		}
		role, ok := roles[d.Src]
		if ok && isNodeRole(role) && nodeMayReach(role, d, rootSet, glueSet, allow) {
			continue
		}
		who := "the " + role
		if !ok {
			who = "a machine that is not of the lab"
		}
		kind := fmt.Sprintf("%s, %s/%d", who, d.Proto, d.Port)
		if found[kind]++; found[kind] > egressShown {
			continue
		}
		if !ok {
			p.add("egress", "a packet from %s, which is no machine of the lab, left: %s", d.Src, d)
			continue
		}
		p.add("egress", "the %s sent a packet outside the table of 11.5: %s", role, d)
	}
	for _, kind := range sortedKeys(found) {
		if n := found[kind]; n > egressShown {
			p.add("egress", "%s: %d packets outside the table in all, the first %d are written above", kind, n, egressShown)
		}
	}
	return p
}

// egressShown is how many packets of one machine, protocol and port the judge writes out one by one.
const egressShown = 10

func nodeMayReach(role string, d dropRec, roots, glue map[netip.Addr]bool, allow []egressRule) bool {
	if (d.Proto == "tcp" || d.Proto == "udp") && d.Port == 53 && (roots[d.Dst] || glue[d.Dst]) {
		return true
	}
	for _, r := range allow {
		if r.Role == role && r.Proto == d.Proto && r.Port == d.Port && r.Dst == d.Dst {
			return true
		}
	}
	return false
}

func countV4(as []netip.Addr) int {
	n := 0
	for _, a := range as {
		if a.Is4() {
			n++
		}
	}
	return n
}

// judgeCanaries requires one canary from the client inside each canary step. Without it a silent log proves nothing: the
// capture, the nft rule and the journal reader may all have stopped.
func judgeCanaries(recs []dropRec, steps []stepRow, roles map[netip.Addr]string, canary string) []string {
	var p problems
	for _, name := range []string{"canary-start", "canary-end"} {
		s, ok := stepByName(steps, name)
		if !ok {
			p.add("canary", "the step %s is missing", name)
			continue
		}
		found := false
		for _, d := range recs {
			if isCanary(d) && roles[d.Src] == canary && d.At >= float64(s.Start-1) && d.At <= float64(s.End+30) {
				found = true
			}
		}
		if !found {
			p.add("canary", "the packet the %s sent to a documentation address in %s never reached the log of the outside link: the log cannot be trusted to be empty", canary, name)
		}
	}
	return p
}

// ---- install --check on a fake system (11.6, 9.3 step 1) ----------------------------------------------------------

// checkRefusedCode is the exit code of `ctrlz-host install --check` on a system that is not Ubuntu 24.04 (9.7 as built).
const checkRefusedCode = 21

// checkCase is what the script keeps of one `install --check`: its exit code, its output, and a hash of the host's files
// before and after.
type checkCase struct {
	RC            string
	Out           string
	Before, After string
}

// judgeCheckRefusal says whether the check refused with its code, with a reason, and touched nothing.
func judgeCheckRefusal(name string, c checkCase) []string {
	var p problems
	if strings.TrimSpace(c.RC) != strconv.Itoa(checkRefusedCode) {
		p.add("check", "%s: exit code %q, want %d", name, strings.TrimSpace(c.RC), checkRefusedCode)
	}
	if strings.TrimSpace(c.Out) == "" {
		p.add("check", "%s: the refusal printed no reason", name)
	}
	b, a := strings.TrimSpace(c.Before), strings.TrimSpace(c.After)
	if b == "" || a == "" {
		p.add("check", "%s: no snapshot of the host before or after, so no change can be ruled out", name)
	} else if b != a {
		p.add("check", "%s: the refused check changed files on the host", name)
	}
	return p
}

// ---- install ---------------------------------------------------------------------------------------------------------

// judgeInstall reads install/first.tsv (host, rc) and install/repeat.tsv (case, rc, healthy): the first install of the
// panel and both nodes ended 0, and an install again over a killed run and over a stopped service ended 0 with the stack
// healthy afterwards.
func judgeInstall(first, repeat [][]string) []string {
	var p problems
	got := map[string]bool{}
	for _, r := range first {
		if len(r) != 2 {
			p.add("install", "a row of first.tsv has %d fields, want 2", len(r))
			continue
		}
		got[r[0]] = true
		if r[1] != "0" {
			p.add("install", "the install of %s ended %s", r[0], r[1])
		}
	}
	for _, h := range []string{rolePanel, roleNode1, roleNode2} {
		if !got[h] {
			p.add("install", "no install of %s is recorded", h)
		}
	}
	cases := map[string]bool{}
	for _, r := range repeat {
		if len(r) != 3 {
			p.add("install", "a row of repeat.tsv has %d fields, want 3", len(r))
			continue
		}
		cases[r[0]] = true
		if r[1] != "0" {
			p.add("install", "the install again over %s ended %s", r[0], r[1])
		}
		if r[2] != "1" {
			p.add("install", "the stack was not healthy after the install again over %s", r[0])
		}
	}
	for _, c := range []string{"killed-run", "stopped-service"} {
		if !cases[c] {
			p.add("install", "the install again over %s was not run", c)
		}
	}
	return p
}

// judgeReleaseHost reads what only a real install from a release can show. images-api.txt is every image request of the panel's Docker:
// the archives are loaded and nothing is ever fetched (p6-ops 9.2); a log with no load in it proves nothing, so it is a break too.
// held.tsv (phase, version) is a package made newer than the release's before the install ran again: it must stay (9.3 step 3).
// cert-apply.tsv (unit, rc, times it saw no Caddy, times it went to its end) is the daily certificate unit run on the installed panel
// (5.6). It ends 0 when it does nothing, so the exit code alone proves nothing: on a release install the hosts the install wrote must
// already count as applied, and the unit must get through.
func judgeReleaseHost(imagesAPI string, held, certs [][]string) []string {
	var p problems
	loads := 0
	for _, l := range strings.Split(imagesAPI, "\n") {
		switch l = strings.TrimSpace(l); {
		case strings.HasSuffix(l, "/images/load"):
			loads++
		case strings.HasSuffix(l, "/images/create"):
			p.add("release", "Docker was asked to fetch an image: %s", l)
		}
	}
	if loads == 0 {
		p.add("release", "the log of Docker holds no image load, so it cannot say that nothing was fetched")
	}
	versions := map[string]string{}
	for _, r := range held {
		if len(r) == 2 {
			versions[r[0]] = r[1]
		}
	}
	if before := versions["before"]; !strings.HasSuffix(before, "+vmlab1") || versions["after"] != before {
		p.add("release", "the newer package was %q before the install ran again and %q after", versions["before"], versions["after"])
	}
	if len(certs) != 1 || len(certs[0]) != 4 {
		p.add("release", "the certificate unit was not run")
	} else if r := certs[0]; r[1] != "0" || r[2] != "0" {
		p.add("release", "the certificate unit ended %s and saw no Caddy %s times", r[1], r[2])
	} else if n, err := strconv.Atoi(r[3]); err != nil || n < 1 {
		p.add("release", "the certificate unit never got to its end (%q times): the hosts of the install did not count as applied", r[3])
	}
	return p
}

// judgeBackupTimers reads backup-timers.tsv (unit, is-enabled, is-active): every backup run of p7-admin-ops 9.1 is scheduled on the
// installed panel. Nothing else of the lab shows it: the alerts at the end say what a run found, not that a daily one is due again.
func judgeBackupTimers(rows [][]string) []string {
	var p problems
	got := map[string]bool{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("backup-timers", "a row has %d fields, want 3", len(r))
			continue
		}
		got[r[0]] = true
		if r[1] != "enabled" || r[2] != "active" {
			p.add("backup-timers", "%s is %q and %q, want enabled and active", r[0], r[1], r[2])
		}
	}
	for _, k := range []string{"wal", "base", "clickhouse", "nightly"} {
		if !got["ctrlz-backup-"+k+".timer"] {
			p.add("backup-timers", "the timer of the %s run was not asked about", k)
		}
	}
	return p
}

// ---- IPv6 -------------------------------------------------------------------------------------------------------------

// judgeIPv6 reads ipv6.tsv rows (phase, target, rc, http code): the panel's page and 9443 fetched from the client over
// IPv6, and again after the neighbour entries were gone. The row ("neighbours", "expired", "0") proves the entries were
// gone, so the second fetch is the one that needs a new neighbour solicitation.
func judgeIPv6(rows [][]string) []string {
	var p problems
	ok := map[string]bool{}
	expired := false
	for _, r := range rows {
		if len(r) != 4 {
			p.add("ipv6", "a row has %d fields, want 4", len(r))
			continue
		}
		if r[0] == "neighbours" && r[1] == "expired" {
			expired = r[2] == "0" && r[3] == "0"
			continue
		}
		// The client is no node, so 9443 drops it (owner decision 9): curl's time limit, never an answer.
		want := r[2] == "0" && r[3] == "200"
		if r[1] == "9443" {
			want = r[2] == "28"
		}
		if want {
			ok[r[0]+"/"+r[1]] = true
		} else {
			p.add("ipv6", "%s %s: rc %s, http %s", r[0], r[1], r[2], r[3])
		}
	}
	for _, ph := range []string{"fresh", "after-expiry"} {
		for _, t := range []string{"panel", "9443"} {
			if !ok[ph+"/"+t] {
				p.add("ipv6", "no expected fetch of %s over IPv6 in the phase %s", t, ph)
			}
		}
	}
	if !expired {
		p.add("ipv6", "nothing shows that the neighbour entries were gone before the second fetch")
	}
	return p
}

// ---- the address of an enrolment ---------------------------------------------------------------------------------------

// judgeEnrolIP reads enrolip.tsv rows (phase, from, curl's exit status): 9443 of the panel fetched while node1's
// enrolment is bound to one address ("first") and after it was changed to the address the node dials from ("own"). The
// bound address answers (0) and every other one times out (28), the client included.
func judgeEnrolIP(rows [][]string) []string {
	var p problems
	want := map[string]string{
		"before/first": "0", "before/own": "28", "before/client": "28",
		"after/own": "0", "after/first": "28", "after/client": "28",
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("enrolip", "a row has %d fields, want 3", len(r))
			continue
		}
		k := r[0] + "/" + r[1]
		w, ok := want[k]
		if !ok {
			p.add("enrolip", "an unknown row %s", k)
			continue
		}
		seen[k] = true
		if r[2] != w {
			p.add("enrolip", "%s: curl ended %s, want %s", k, r[2], w)
		}
	}
	for _, k := range []string{"before/first", "before/own", "before/client", "after/own", "after/first", "after/client"} {
		if !seen[k] {
			p.add("enrolip", "%s was not tried", k)
		}
	}
	return p
}

// ---- protocols ---------------------------------------------------------------------------------------------------------

// judgeProtocols reads protocols.tsv rows (protocol, rcode, answer): each of the five answered NOERROR with the
// address the lab's test name carries.
func judgeProtocols(rows [][]string, want string) []string {
	var p problems
	got := map[string]bool{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("protocols", "a row has %d fields, want 3", len(r))
			continue
		}
		if r[1] != "NOERROR" || r[2] != want {
			p.add("protocols", "%s answered %s %q, want NOERROR %q", r[0], r[1], r[2], want)
			continue
		}
		got[r[0]] = true
	}
	for _, pr := range protocols {
		if !got[pr] {
			p.add("protocols", "no good answer over %s from the client", pr)
		}
	}
	return p
}

// ---- listeners (T-005) --------------------------------------------------------------------------------------------

// listener is one line of `ss -lntuH`, off loopback.
type listener struct {
	Proto string
	Addr  string // "" for a wildcard
	Port  int
}

var reZone = regexp.MustCompile(`%.*$`)

// parseSS reads `ss -lntuH` and drops loopback. A wildcard local address (0.0.0.0, [::], *) has Addr "".
func parseSS(text string) ([]listener, []string) {
	var out []listener
	var p []string
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 || (f[0] != "tcp" && f[0] != "udp") {
			p = append(p, fmt.Sprintf("listeners: a line of ss cannot be read: %q", l))
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			p = append(p, fmt.Sprintf("listeners: %q has no port", local))
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		host := strings.Trim(reZone.ReplaceAllString(local[:i], ""), "[]")
		if err != nil {
			p = append(p, fmt.Sprintf("listeners: %q has no port", local))
			continue
		}
		if host == "*" || host == "0.0.0.0" || host == "::" {
			out = append(out, listener{Proto: f[0], Port: port})
			continue
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			p = append(p, fmt.Sprintf("listeners: %q is not an address", host))
			continue
		}
		if a.IsLoopback() {
			continue
		}
		out = append(out, listener{Proto: f[0], Addr: a.Unmap().String(), Port: port})
	}
	return out, p
}

// listenerPlan is listeners/expect.tsv: rows (node, proto, address, port) the lab configuration says a node listens on.
type listenerPlan map[string][][3]string // node -> (proto, addr, port)

func parsePlan(rows [][]string) (listenerPlan, []string) {
	plan := listenerPlan{}
	var p []string
	for _, r := range rows {
		if len(r) != 4 {
			p = append(p, "listeners: a row of expect.tsv has the wrong number of fields")
			continue
		}
		if _, err := strconv.Atoi(r[3]); err != nil {
			p = append(p, "listeners: a port of expect.tsv is not a number")
			continue
		}
		plan[r[0]] = append(plan[r[0]], [3]string{r[1], r[2], r[3]})
	}
	return plan, p
}

// judgePlan guards the plan itself: a plan the script weakened would pass any machine. The spec fixes the floor: on the
// node's DNS_IP TCP 53, 443 and 853, UDP 53, 443 and 853, and SSH on every address.
func judgePlan(plan listenerPlan, node, dnsIP string) []string {
	var p problems
	have := map[string]bool{}
	for _, e := range plan[node] {
		have[e[0]+"/"+e[1]+"/"+e[2]] = true
	}
	for _, pr := range []string{"tcp", "udp"} {
		for _, port := range []string{"53", "443", "853"} {
			if !have[pr+"/"+dnsIP+"/"+port] {
				p.add("listeners", "the plan of %s leaves out %s %s on its DNS_IP", node, pr, port)
			}
		}
	}
	return p
}

// allowedBare are the listeners any lab node may have besides the plan: SSH on every address, and the DHCP clients.
func allowedBare(l listener) bool {
	switch {
	case l.Proto == "tcp" && l.Port == 22 && l.Addr == "":
		return true
	case l.Proto == "udp" && (l.Port == 68 || l.Port == 546) && l.Addr == "":
		return true
	}
	return false
}

// judgeSS is the node half of T-005: ss shows every planned listener, and nothing else off loopback but SSH and the
// DHCP client. A planned listener that is missing is a service that is not up; an extra one is a port the product opened
// that the plan does not know.
func judgeSS(node string, ss []listener, plan [][3]string) []string {
	var p problems
	want := map[string]bool{}
	for _, e := range plan {
		want[e[0]+"/"+e[1]+"/"+e[2]] = true
	}
	seen := map[string]bool{}
	for _, l := range ss {
		key := l.Proto + "/" + l.Addr + "/" + strconv.Itoa(l.Port)
		seen[key] = true
		if !want[key] && !allowedBare(l) {
			p.add("listeners", "%s listens on %s %s port %d, which the plan does not name", node, l.Proto, orWild(l.Addr), l.Port)
		}
	}
	for k := range want {
		if !seen[k] {
			p.add("listeners", "%s does not listen on %s", node, k)
		}
	}
	return p
}

func orWild(a string) string {
	if a == "" {
		return "every address"
	}
	return a
}

// judgeScan is the client half of T-005: a TCP connect to every port of each node address finds exactly the planned TCP
// ports, plus SSH on every scanned address. rows are (addr, port) of open ports and ("scanned", addr, count).
func judgeScan(node string, rows [][]string, plan [][3]string, own []string) []string {
	var p problems
	scanned := map[string]bool{}
	open := map[string]bool{}
	for _, r := range rows {
		switch {
		case len(r) == 3 && r[0] == "scanned":
			if r[2] == "65535" {
				scanned[r[1]] = true
			} else {
				p.add("scan", "%s: %s was scanned on %s ports, want 65535", node, r[1], r[2])
			}
		case len(r) == 2:
			open[r[0]+"/"+r[1]] = true
		default:
			p.add("scan", "%s: a row has the wrong shape", node)
		}
	}
	want := map[string]bool{}
	addrs := map[string]bool{}
	for _, a := range own {
		addrs[a] = true
	}
	for _, e := range plan {
		addrs[e[1]] = true
		if e[0] == "tcp" {
			want[e[1]+"/"+e[2]] = true
		}
	}
	for a := range addrs {
		want[a+"/22"] = true
		if !scanned[a] {
			p.add("scan", "%s: the address %s was never scanned", node, a)
		}
	}
	for k := range open {
		if !want[k] {
			p.add("scan", "%s: %s is open and the plan does not name it", node, k)
		}
	}
	for k := range want {
		if !open[k] {
			p.add("scan", "%s: %s is in the plan and was not found open", node, k)
		}
	}
	return p
}

// ---- host filter (T-005, 7.5) ---------------------------------------------------------------------------------------

// judgeHostFilter reads hostfilter.tsv rows (phase, value, seconds): no fault before, the fault raised after a foreign drop rule
// within the agent's period plus the hub's beat, and cleared after the rule was removed. The value is the fault (0|1), except in
// two rows. `node` says which detector the node under test has (new|old). For a new one `found` is 1 when the runbook's grep of
// the journal named the chain of the rule, and `harmless` is the fault after the rule went while rules that must not count stood
// (0 is right). An old node has neither, and both rows say `-`: written down, not judged.
func judgeHostFilter(rows [][]string) []string {
	var p problems
	want := []struct {
		phase   string
		present string
	}{{"before", "0"}, {"rule", "1"}, {"removed", "0"}}
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("hostfilter", "a row has %d fields, want 3", len(r))
			continue
		}
		got[r[0]] = r
	}
	switch node := got["node"]; {
	case node == nil:
		p.add("hostfilter", "the phase node was not recorded")
	case node[1] == "new":
		want = append(want, struct {
			phase   string
			present string
		}{"found", "1"}, struct {
			phase   string
			present string
		}{"harmless", "0"})
	case node[1] == "old":
		want = append(want, struct {
			phase   string
			present string
		}{"found", "-"}, struct {
			phase   string
			present string
		}{"harmless", "-"})
	default:
		p.add("hostfilter", "which detector the node has was not read: %q", node[1])
	}
	for _, w := range want {
		r, ok := got[w.phase]
		if !ok {
			p.add("hostfilter", "the phase %s was not recorded", w.phase)
			continue
		}
		if r[1] != w.present {
			if w.phase == "found" {
				p.add("hostfilter", "the journal line of the rule found: got %s, want %s", r[1], w.present)
			} else {
				p.add("hostfilter", "in the phase %s the host_filter fault was %s, want %s", w.phase, r[1], w.present)
			}
		}
		if secs, err := strconv.Atoi(r[2]); err != nil || secs < 0 || secs > 15*60 {
			p.add("hostfilter", "the phase %s took %q seconds, want at most 900 (10 minute check and one beat)", w.phase, r[2])
		}
	}
	return p
}

// judgeAdminTerm reads admin-term.tsv (case, seen, rc, containers, files, run directories): a reset stopped with TERM left nothing
// behind (p7-admin-ops 10.10.8, AVS3-1). A run that never saw the one-off stopped nothing, so it proves nothing and is a finding.
func judgeAdminTerm(rows [][]string) []string {
	var p problems
	ran := false
	for _, r := range rows {
		if len(r) != 6 || r[0] != "reset-term" {
			p.add("admin-term", "a row is not the reset-term row of 6 fields: %q", r)
			continue
		}
		ran = true
		if r[1] != "1" {
			p.add("admin-term", "the one-off container was never seen, so the TERM stopped nothing")
		}
		if r[2] != "1" {
			p.add("admin-term", "the stopped reset ended %s, want 1", r[2])
		}
		for i, what := range []string{"one-off admin containers left", "new password files left", "run directories left"} {
			if r[3+i] != "0" {
				p.add("admin-term", "%s: %s", what, r[3+i])
			}
		}
	}
	if !ran {
		p.add("admin-term", "the stopped reset was not run")
	}
	return p
}

// ---- small named checks ----------------------------------------------------------------------------------------------

// judgeNamedOK reads rows (name, ok|fail) and requires each name of want to be ok.
func judgeNamedOK(verdict string, rows [][]string, want []string) []string {
	var p problems
	got := map[string]string{}
	for _, r := range rows {
		if len(r) != 2 {
			p.add(verdict, "a row has %d fields, want 2", len(r))
			continue
		}
		got[r[0]] = r[1]
	}
	for _, n := range want {
		switch got[n] {
		case "ok":
		case "":
			p.add(verdict, "%s was not recorded", n)
		default:
			p.add(verdict, "%s: %s", n, got[n])
		}
	}
	return p
}

// judgeImports reads import.tsv rows (kind, version, state, code): each importable kind is staged or active, and each reserved
// kind is refused by the panel itself. "Refused" is the script's word for an upload the worker answered with the code
// kind_refused; a call of the script's own that failed before the panel saw the file (start_000, chunk_413, timeout, ...) keeps
// its own state and code, and a lab whose admin session was broken at the time would otherwise have passed both reserved kinds
// without the panel ever seeing them (P6O15-r1-3).
func judgeImports(rows [][]string) []string {
	var p problems
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) != 4 {
			p.add("import", "a row has %d fields, want 4", len(r))
			continue
		}
		got[r[0]] = r
	}
	for _, k := range importedKinds {
		r, ok := got[k]
		if !ok {
			p.add("import", "the kind %s was not imported", k)
			continue
		}
		if v, err := strconv.Atoi(r[1]); err != nil || v <= 0 {
			p.add("import", "the kind %s has the version %q", k, r[1])
		}
		if r[2] != "active" && r[2] != "staged" {
			p.add("import", "the kind %s is %s after its import (%s)", k, r[2], r[3])
		}
	}
	for _, k := range refusedKinds {
		r, ok := got[k]
		if !ok {
			p.add("import", "the reserved kind %s was not tried", k)
			continue
		}
		if r[2] != "refused" || r[3] != "kind_refused" {
			p.add("import", "the reserved kind %s ended %s with %q, the panel's own refusal is refused with kind_refused", k, r[2], r[3])
		}
	}
	return p
}

// refusalCodes are the exit codes the product gives for the two refusals of 11.4: `ctrlz root rotate` with an option left out is
// a wrong use (2, internal/rootcmd), and `ctrlz-host root install` of a root that lacks this host's key fails (1,
// internal/hostcli). Any other non-zero status (a tool that is not there, an unknown flag, a file that is missing) is a slip
// of the lab and not the refusal.
var refusalCodes = map[string]string{"rotate-missing-option": "2", "install-without-host-key": "1"}

// judgeRotation reads rotation.tsv rows (host, version before, version after) and rotation-refusals.tsv rows (case, rc,
// changed, reason): every host moved to a higher root, and the two refusals of 11.4 ended with the exit code of that refusal,
// said why in the tool's own words, and changed nothing.
func judgeRotation(rows, refusals [][]string) []string {
	var p problems
	seen := map[string]bool{}
	for _, r := range rows {
		if len(r) != 3 {
			p.add("rotation", "a row has %d fields, want 3", len(r))
			continue
		}
		b, e1 := strconv.Atoi(r[1])
		a, e2 := strconv.Atoi(r[2])
		if e1 != nil || e2 != nil {
			p.add("rotation", "%s: a version is not a number", r[0])
			continue
		}
		seen[r[0]] = true
		if a <= b {
			p.add("rotation", "%s: the root went from %d to %d, it must go up", r[0], b, a)
		}
	}
	for _, h := range []string{rolePanel, roleNode1, roleNode2} {
		if !seen[h] {
			p.add("rotation", "no root version is recorded for %s", h)
		}
	}
	cases := map[string]bool{}
	for _, r := range refusals {
		if len(r) != 4 {
			p.add("rotation", "a refusal row has %d fields, want 4", len(r))
			continue
		}
		cases[r[0]] = true
		if want, ok := refusalCodes[r[0]]; ok && r[1] != want {
			p.add("rotation", "%s ended %s, the refusal ends %s", r[0], r[1], want)
		}
		if r[2] != "0" {
			p.add("rotation", "%s changed something although it was refused", r[0])
		}
		if r[3] != "1" {
			p.add("rotation", "%s: the tool did not give the reason of the refusal in its own words", r[0])
		}
	}
	for c := range refusalCodes {
		if !cases[c] {
			p.add("rotation", "the refusal %s was not tried", c)
		}
	}
	return p
}

// judgeUnbound reads unbound.tsv rows (case, rc, version before, version after, answers 0|1, imported 0|1, accepted 0|1,
// fetched 0|1, rolled 0|1). Every case must have got as far as the node: the panel took the file (imported), accepted the
// fetch (accepted) and saw the node hold it (fetched), and rc is the exit code of the node's own `upgrade unbound` ("-" when it
// never ran). An upgrade ends 0 and moves the version. A forced failure ends non-zero, says that the previous set is back
// (rolled), leaves the version where it was and the node answering: a version that did not move because nothing was tried is
// no rollback (P6O15-r1-2).
func judgeUnbound(rows [][]string) []string {
	var p problems
	seen := map[string]bool{}
	for _, r := range rows {
		if len(r) != 9 {
			p.add("unbound", "a row has %d fields, want 9", len(r))
			continue
		}
		seen[r[0]] = true
		if r[4] != "1" {
			p.add("unbound", "%s: the node did not answer after the step", r[0])
		}
		for i, what := range []string{5: "the panel did not take the file", 6: "the panel did not accept the fetch", 7: "the node did not report the file ready"} {
			if what == "" {
				continue
			}
			if r[i] != "1" {
				p.add("unbound", "%s: %s, so the node never ran the package", r[0], what)
			}
		}
		rc, err := strconv.Atoi(r[1])
		if err != nil {
			p.add("unbound", "%s: the upgrade command did not run (rc %q)", r[0], r[1])
			continue
		}
		switch r[0] {
		case "upgrade":
			if rc != 0 {
				p.add("unbound", "the upgrade ended %d", rc)
			}
			if r[2] == r[3] {
				p.add("unbound", "the upgrade left the version at %s", r[3])
			}
		default: // every other case is a forced failure
			if rc == 0 {
				p.add("unbound", "%s ended 0, a forced failure must not succeed", r[0])
			}
			if r[8] != "1" {
				p.add("unbound", "%s: the node did not say that the previous set is back", r[0])
			}
			if r[2] != r[3] {
				p.add("unbound", "%s: the version is %s after a rollback, it was %s before", r[0], r[3], r[2])
			}
		}
	}
	for _, c := range []string{"upgrade", "rollback"} {
		if !seen[c] {
			p.add("unbound", "the case %s was not run", c)
		}
	}
	return p
}

// positiveChecks are the rows of positive.tsv the panel row of 11.5 asks for that no step shows by ending green: the first
// publish reached each node, and both dashboards (placeholder pages in the lab) answer. Login, enrolment and Heartbeat are what
// install-nodes does, and judgeSteps requires that step to end ok.
var positiveChecks = []string{"publish-node1", "publish-node2", "dashboard-panel", "dashboard-admin"}

// f1Earliest is the soonest F1 can act after a power cut, in seconds: three probe rounds 5 s apart must fail (the first at the
// cut at best, so the third 10 s later) and the row's inputs must then hold for 5 s (SC 8a.3, 8a.6). A node that reads as
// withdrawn sooner was not withdrawn for this cut. Whole seconds cannot read less than the true 15.
const f1Earliest = 15

// judgeFailover reads power/primary.f1: (before, the hub's flag of the primary just before its power was cut) and (withdrawn,
// seconds or never). The primary was in the answer, and the hub's own view of the dead primary says its DNS is withdrawn within
// the failover time (F1) and not sooner than F1 can act, so the client's move to the fallback follows the product's decision
// about this cut and not the script's clock (P6O15-r1-4) or an earlier withdrawal.
func judgeFailover(rows [][]string, maxSeconds int) []string {
	var p problems
	if len(rows) != 2 || len(rows[0]) != 2 || len(rows[1]) != 2 || rows[0][0] != "before" || rows[1][0] != "withdrawn" {
		p.add("failover", "the file holds %d rows, want (before, flag) and (withdrawn, seconds)", len(rows))
		return p
	}
	if rows[0][1] != "false" {
		p.add("failover", "the primary was not in the answer before its power was cut (dns_withdrawn %q), so the cut shows nothing", rows[0][1])
	}
	secs, err := strconv.Atoi(rows[1][1])
	switch {
	case err != nil:
		p.add("failover", "the hub never withdrew the powered-off primary (%q)", rows[1][1])
	case secs < f1Earliest:
		p.add("failover", "the hub read the primary withdrawn %d seconds after the cut, and F1 cannot act before %d", secs, f1Earliest)
	case secs > maxSeconds:
		p.add("failover", "the hub withdrew the powered-off primary after %d seconds, the limit is %d", secs, maxSeconds)
	}
	return p
}

// allowedAlertKind says whether an alert kind may be open at the end of a lab run: the sources are cut, so the fetches of the
// updater fail and say so (update_*), and a lab that reached ACME or the SMS gateways would say so with their own (cert_*,
// acme_*, caa_missing, sms_*). The step backup of `base` and the panel upgrade of `upgrade` type `ctrlz backup init` and take a
// backup, and the lab has no second machine, so the alert that the backups stay on this one is true (backup_no_offsite, 9.3). It
// is named alone: every other backup_* kind means a backup that did not run. backup_no_recipient among them: the backup timers
// run from the install on, so it is true until that `backup init`, and the worker's watch ends it on its next beat, long before
// the alerts are read. "Nothing else does" is what 11.5 asks: a node alert (host_filter, proxy_unreachable, root_refused, ...)
// or any other kind is something the lab broke.
func allowedAlertKind(kind string) bool {
	for _, pre := range []string{"update_", "cert_", "acme_", "sms_"} {
		if strings.HasPrefix(kind, pre) {
			return true
		}
	}
	return kind == "caa_missing" || kind == "backup_no_offsite"
}

// judgeBaseAlerts is judgeAlerts for the scenario `base`. No node there has a path to an authority: the resolve check of a node
// asks random names under com, net and org (SC 11), so every node reports no healthy path all the time, and the hub rightly holds
// node_cannot_resolve open for it (8a.4 Admin, one row for each node). It is wanted for every node: a missing one means the
// check is dead. A scenario with the lab's authority accepts none outside the cases that cause it.
//
// One failover_withdrawal is wanted too. The step power-off-primary cuts the primary and the hub rightly gives its global name to
// the fallback; a primary that reports Isolated is never fit to take it back (failover row F3), so the alert stays open to the
// end (before its own cut the step ends the withdrawal F0 gave node1, by F1 of node2, whose alert F1 of node1 ends in turn).
// None means the failover did not happen or was undone under an unfit node; a second one is a node no step cut.
//
// failover_flapping is wanted with it. The step brings node1 into the answer by F1 of the fallback, which is a failback of node1
// (SC 8a.6: F1 sets dns_last_failback_at of a withdrawn peer), and cuts it within the flap window, so the hub rightly says node1
// is flapping and holds that alert open until an admin acknowledges it (8a.4 Admin). F1 of node1 fails node2 back in turn, and
// the step reboot restarts node2 within the window too: when the hub sees it dead before it is up again there is a second one.
// None means the flap rule did not fire for a withdrawal it must fire for; a third is a node that no step cut.
func judgeBaseAlerts(rows [][]string, nodes int) []string {
	var rest [][]string
	got := map[string]string{"node_cannot_resolve": "0", "failover_withdrawal": "0", "failover_flapping": "0"}
	for _, r := range rows {
		if len(r) == 2 && got[r[0]] != "" {
			got[r[0]] = r[1]
			continue
		}
		rest = append(rest, r)
	}
	p := problems(judgeAlerts(rest))
	if n := got["node_cannot_resolve"]; n != strconv.Itoa(nodes) {
		p.add("alerts", "%s alert(s) of the kind node_cannot_resolve are open, want one for each of the %d nodes: none has a path to an authority", n, nodes)
	}
	if n := got["failover_withdrawal"]; n != "1" {
		p.add("alerts", "%s alert(s) of the kind failover_withdrawal are open, want 1: the primary's power was cut and an isolated primary never fails back", n)
	}
	if n := got["failover_flapping"]; n != "1" && n != "2" {
		p.add("alerts", "%s alert(s) of the kind failover_flapping are open, want 1, or 2 with the reboot of node2: the primary is cut within the flap window of the failback the script makes", n)
	}
	return p
}

// judgeAlerts reads alerts.tsv (kind, count of the alerts open at the end of the soak).
func judgeAlerts(rows [][]string) []string {
	var p problems
	for _, r := range rows {
		if len(r) != 2 {
			p.add("alerts", "a row has %d fields, want 2", len(r))
			continue
		}
		// The lab's registry leaves New Domains unannounced (no fixture stands for its millions of names), so its one filter is
		// unavailable and the panel rightly says so once a version is released. A second one would be a filter the lab broke.
		// The lab sets the domain once, after the install, so the hub replaces the zone CA of the placeholder zone with that of
		// dns_zone and says so (p4-nodes 4.3). A second one would be a CA replaced again, which no step of a run asks for.
		if r[0] == "zone_ca_reissued" && r[1] == "1" {
			continue
		}
		if r[0] == "catalog_filter_unavailable" && r[1] == "1" {
			continue
		}
		if !allowedAlertKind(r[0]) {
			p.add("alerts", "%s alert(s) of the kind %s are open, and nothing in the table of 11.5 explains them", r[1], r[0])
		}
	}
	return p
}

// judgeCertRenew reads cert-renew.tsv: the unit, how the apply by hand ended, apply_pending before the unit ran, how the unit
// ended, the serial that was uploaded, the serial 443 serves after it, and apply_pending then. The daily unit brings a renewed
// certificate to Caddy and the panel records it (5.6).
func judgeCertRenew(rows [][]string) []string {
	var p problems
	if len(rows) != 1 || len(rows[0]) != 7 {
		p.add("release", "no certificate was renewed on the installed panel")
		return p
	}
	r := rows[0]
	if r[1] != "0" {
		p.add("release", "the apply of the hosts by hand ended %s", r[1])
	}
	if r[2] != "true" {
		p.add("release", "nothing was pending before the certificate unit (%q), so it proves nothing", r[2])
	}
	if r[3] != "0" {
		p.add("release", "the certificate unit ended %s on a renewed certificate", r[3])
	}
	if r[4] == "" || !strings.EqualFold(r[4], r[5]) {
		p.add("release", "443 serves the serial %q, not the renewed %q", r[5], r[4])
	}
	if r[6] != "false" {
		p.add("release", "the renewed certificate is not recorded as applied (apply_pending %q)", r[6])
	}
	return p
}

// ---- availability ---------------------------------------------------------------------------------------------------

// judgeAvailability reads a series of probes taken while a machine was off. off and on are the Unix seconds the machine
// was powered off and on. Every probe at or after off+grace and before on must be NOERROR, at least one such probe must
// exist at every maxGap seconds (a prober that died is no proof), and after on the answers must be good again within
// recover seconds.
func judgeAvailability(verdict string, pr []probe, off, on, grace, maxGap, back int64, want string) []string {
	var p problems
	if on <= off || on-off < grace+maxGap {
		p.add(verdict, "the machine was off for %d seconds, too short to judge", on-off)
		return p
	}
	var prev = off + grace
	bad := 0
	for _, x := range pr {
		if x.At < off+grace || x.At >= on {
			continue
		}
		if x.At-prev > maxGap {
			p.add(verdict, "no probe between %d and %d seconds after the power-off: the prober was silent", prev-off, x.At-off)
		}
		prev = x.At
		if x.Rcode != "NOERROR" || x.Answer != want {
			bad++
		}
	}
	if on-prev > maxGap {
		p.add(verdict, "no probe in the last %d seconds before the machine came back", on-prev)
	}
	if bad > 0 {
		p.add(verdict, "%d probes failed while the machine was off, after the grace of %d seconds", bad, grace)
	}
	recovered := false
	for _, x := range pr {
		if x.At >= on && x.At <= on+back && x.Rcode == "NOERROR" && x.Answer == want {
			recovered = true
		}
	}
	if !recovered {
		p.add(verdict, "no good answer within %d seconds after the machine came back", back)
	}
	return p
}

// judgeReboot reads reboot.tsv rows (vm, boot id before, boot id after, seconds until ssh, services ok 0|1).
func judgeReboot(rows [][]string) []string { return judgeRebootOf(rows, allRoles) }

// judgeRebootOf is judgeReboot for the machines the run has.
func judgeRebootOf(rows [][]string, want []string) []string {
	var p problems
	seen := map[string]bool{}
	for _, r := range rows {
		if len(r) != 5 {
			p.add("reboot", "a row has %d fields, want 5", len(r))
			continue
		}
		seen[r[0]] = true
		if r[1] == "" || r[2] == "" || r[1] == r[2] {
			p.add("reboot", "%s: the boot id did not change, so the machine never rebooted", r[0])
		}
		if s, err := strconv.Atoi(r[3]); err != nil || s < 0 || s > 600 {
			p.add("reboot", "%s: back after %q seconds, want at most 600", r[0], r[3])
		}
		if r[4] != "1" {
			p.add("reboot", "%s: its services were not up after the reboot", r[0])
		}
	}
	for _, v := range want {
		if !seen[v] {
			p.add("reboot", "%s was not rebooted", v)
		}
	}
	return p
}

var reDoctorFail = regexp.MustCompile(`(?i)\b(fail|failed|error)\b`)

// judgeDoctor reads the exit code and the output of `ctrlz doctor`: it exits 0, it printed its rows, and no row says
// failed.
func judgeDoctor(rc, out string) []string {
	var p problems
	if strings.TrimSpace(rc) != "0" {
		p.add("doctor", "ctrlz doctor exited %q", strings.TrimSpace(rc))
	}
	lines := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		lines++
		if reDoctorFail.MatchString(l) {
			p.add("doctor", "a row failed: %s", strings.TrimSpace(l))
		}
	}
	if lines < 8 {
		p.add("doctor", "the output has %d rows, 9.4 lists more than 8 checks", lines)
	}
	return p
}

// judgeSoak is the 60 minute run: the step lasted its minutes, probes ran all the way with no gap over 60 seconds and
// none failed, and every node was alive at every minute of the panel's view.
func judgeSoak(s stepRow, minutes int, pr []probe, beats [][]string, want string) []string {
	var p problems
	need := int64(minutes) * 60
	if s.End-s.Start < need-5 {
		p.add("soak", "the soak lasted %d seconds, want %d", s.End-s.Start, need)
	}
	if len(pr) == 0 {
		p.add("soak", "no probe was made")
		return p
	}
	if pr[0].At > s.Start+60 || pr[len(pr)-1].At < s.End-60 {
		p.add("soak", "the probes do not span the whole soak")
	}
	failed := 0
	for i, x := range pr {
		if x.Rcode != "NOERROR" || x.Answer != want {
			failed++
		}
		if i > 0 && x.At-pr[i-1].At > 60 {
			p.add("soak", "no probe for %d seconds at %d seconds into the soak", x.At-pr[i-1].At, pr[i-1].At-s.Start)
		}
	}
	if failed > 0 {
		p.add("soak", "%d of %d probes failed", failed, len(pr))
	}
	if len(beats) < minutes-2 {
		p.add("soak", "%d heartbeat rows, want about %d (one a minute)", len(beats), minutes)
	}
	for _, r := range beats {
		if len(r) != 3 {
			p.add("soak", "a heartbeat row has %d fields, want 3", len(r))
			continue
		}
		if r[2] != "1" {
			p.add("soak", "%s was not alive at %s", r[1], r[0])
		}
	}
	return p
}

// ---- secrets ---------------------------------------------------------------------------------------------------------

var rePrivateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)

// judgeNoSecrets scans the text of every collected file (name -> text) for a secret value the script knew (the
// bootstrap password, an enrolment token, a TOTP seed) and for a private key. The list itself lives outside the log
// directory. A value under 8 characters is refused as a list entry, because it would match anything.
func judgeNoSecrets(files map[string]string, secrets []string) []string {
	var p problems
	if len(secrets) == 0 {
		p.add("secrets", "the list of secret values is empty: nothing was checked")
	}
	for _, s := range secrets {
		if len(s) < 8 {
			p.add("secrets", "a value of the secret list is shorter than 8 characters and would match anything")
		}
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t := files[n]
		if rePrivateKey.MatchString(t) {
			p.add("secrets", "%s holds a private key", n)
		}
		for _, s := range secrets {
			if len(s) >= 8 && strings.Contains(t, s) {
				p.add("secrets", "%s holds a secret value of the lab", n)
				break
			}
		}
	}
	return p
}

// probeCycleSlack is what the prober needs after the hub withdraws a dead primary before no probe can still be on it: the
// withdrawal is seen by a poll every 3 seconds, the prober reads the flag once per iteration (a 10 second sleep, then the
// probe, whose own timeout is 5 seconds plus the ssh hop), and the probe is stamped before it runs. 30 seconds covers the sum
// with room (P6O15-r2-2).
const probeCycleSlack = 30

// availabilityGrace is the time after the power-off of the primary in which a failing probe is not held against the product:
// F1's limit for the hub to withdraw the node, and one prober cycle for the client to follow the hub's decision.
func availabilityGrace(failover int64) int64 { return failover + probeCycleSlack }
