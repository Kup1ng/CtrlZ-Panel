package vmlab

// What the judge of the scenario `adopt` says about the owner's users and nodes (p7-panel-convert 11, V): the two nodes answered
// every question of the customer through every case, how long the panel was closed, and, after the clean run and after one way
// back, the customer's session and sign-in, the analytics of the window, a policy change that both nodes took and the time both
// nodes take from the panel.

import (
	"slices"
	"strconv"
)

// adoptAfter are the cases after which the script asks as the customer does (adopt_after): the conversion, and one way back.
var adoptAfter = map[string]bool{"clean": true, "app-unhealthy": true}

var (
	adoptNodeNames = []string{"node1", "node2"}
	adoptProtos    = []string{"plain", "dot", "doh"}
)

const (
	adoptAllowed = "11.78.0.1" // FAULT_ANSWER of faultlib.sh
	adoptBlocked = "0.0.0.0"
	// adoptSilence is the longest a stream of questions may stand still: a question is asked each second and given up after 8 s.
	adoptSilence = 10.0
	// adoptPolicyTake is how long a node may take to answer by a rule the customer has just added.
	adoptPolicyTake = 120
	// adoptPanel is IP4[panel] of lib.sh, the one time source a node of the lab has.
	adoptPanel = "10.77.0.10"
	// adoptKeyAge is the most that may lie between a node's last key exchange with the panel and its reading, in seconds:
	// the script forces one and then waits at most 120 s.
	adoptKeyAge = 300
)

// adoptSeeded are the two tenants of the old layout's seed, neither of which asks a node anything.
var adoptSeeded = []string{"00000000-0000-7000-8000-0000000a0001", "00000000-0000-7000-8000-0000000b0001"}

// adoptClosedLimit is how long the panel's page may be missing in a case, in seconds. The clean run has its own bound
// (judgeAdoptProbe).
func adoptClosedLimit(c adoptCase) int64 {
	switch {
	case c.name == "clean":
		return 0
	case c.adopted && !c.reboot:
		// The panel stands adopted and nothing converts it: it is not closed at all.
		return 30
	case c.reboot:
		return 600
	}
	// The window with its way back (p7-panel-convert 10).
	return 22 * 60
}

// adoptClosed is the longest stretch of the probe with no page of the old panel or of the new one.
func adoptClosed(rows [][]string) (closed, first, last int64) {
	var good int64
	for _, r := range rows {
		if len(r) != 2 {
			continue
		}
		t, err := strconv.ParseInt(r[0], 10, 64)
		if err != nil {
			continue
		}
		if first == 0 {
			first, good = t, t
		}
		last = t
		if r[1] == "old" || r[1] == "new" {
			closed, good = max(closed, t-good), t
		}
	}
	return max(closed, last-good), first, last
}

// judgeAdoptDNS: no answer of either node is lost or changed, over plain DNS, DoT and DoH, a blocked name and an allowed one, and
// every stream of questions spans what the probe saw of the case.
func judgeAdoptDNS(p *problems, c adoptCase, rows [][]string, first, last int64) {
	series := map[string][]float64{}
	wrong, example := 0, ""
	for _, r := range rows {
		if len(r) != 7 {
			p.add(c.name, "a row of dns.tsv has %d fields", len(r))
			return
		}
		at, err := strconv.ParseFloat(r[0], 64)
		if err != nil {
			p.add(c.name, "a row of dns.tsv holds no time: %q", r[0])
			return
		}
		key := r[1] + " " + r[2] + " " + r[3]
		series[key] = append(series[key], at)
		want := adoptAllowed
		if r[3] == "blk" {
			want = adoptBlocked
		}
		if r[5] != "NOERROR" || r[6] != want {
			if wrong == 0 {
				example = key + " at " + r[0] + ": " + r[5] + " " + r[6] + ", want NOERROR " + want
			}
			wrong++
		}
	}
	if wrong != 0 {
		p.add(c.name, "%d of %d answers of the nodes were lost or changed, the first %s", wrong, len(rows), example)
	}
	for _, node := range adoptNodeNames {
		for _, proto := range adoptProtos {
			for _, kind := range []string{"blk", "ok"} {
				key := node + " " + proto + " " + kind
				at := series[key]
				if len(at) == 0 {
					p.add(c.name, "%s was never asked", key)
					continue
				}
				slices.Sort(at)
				if at[0] > float64(first)+adoptSilence || at[len(at)-1] < float64(last)-adoptSilence {
					p.add(c.name, "%s was asked from %.0f to %.0f, and the case ran from %d to %d", key, at[0], at[len(at)-1], first, last)
				}
				for i := 1; i < len(at); i++ {
					if at[i]-at[i-1] > adoptSilence {
						p.add(c.name, "%s was not asked for %.0f s after %.0f", key, at[i]-at[i-1], at[i-1])
						break
					}
				}
			}
		}
	}
}

// judgeAdoptLogin: the session from before is still open (p7-panel-convert 13, "Sessions | Stay"), and the password and the TOTP
// secret made before open a new one. The admin's do too.
func judgeAdoptLogin(p *problems, c adoptCase, rows [][]string) {
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) == 3 {
			got[r[0]] = r[1:]
		}
	}
	for _, want := range [][3]string{{"password", "200", "mfa_required"}, {"totp", "200", "authenticated"}, {"admin", "200", "ok"}} {
		if v := got[want[0]]; len(v) != 2 || v[0] != want[1] || v[1] != want[2] {
			p.add(c.name, "the sign-in step %s gave %v, want %s %s", want[0], v, want[1], want[2])
		}
	}
	v := got["session_before"]
	if len(v) != 2 || v[0] != "200" {
		p.add(c.name, "the session from before the case was answered %v, want 200", v)
		return
	}
	// An older session would have ended by itself (two hours idle), and then a 200 says nothing was read right.
	if age, err := strconv.Atoi(v[1]); err != nil || age < 1 || age >= 7200 {
		p.add(c.name, "the session from before was %q s old when it was asked", v[1])
	}
}

// judgeAdoptAnalytics: every question a node answered during the case is stored once, for the customer that asked it.
func judgeAdoptAnalytics(p *problems, c adoptCase, dns, ch [][]string) {
	asked := map[string]bool{}
	for _, r := range dns {
		if len(r) == 7 && r[5] != "FAIL" {
			asked[r[4]] = true
		}
	}
	if len(asked) == 0 {
		p.add(c.name, "no question of the case was answered, so ClickHouse has nothing to hold")
		return
	}
	tenants := map[string]bool{}
	stored := map[string]int{}
	twice := 0
	for _, r := range ch {
		if len(r) != 3 {
			p.add(c.name, "a row of ch.tsv has %d fields", len(r))
			return
		}
		n, err := strconv.Atoi(r[2])
		if err != nil || n < 1 {
			p.add(c.name, "a row of ch.tsv holds no count: %q", r[2])
			return
		}
		stored[r[0]] += n
		tenants[r[1]] = true
	}
	missing := 0
	for name := range asked {
		switch {
		case stored[name] == 0:
			missing++
		case stored[name] > 1:
			twice++
		}
	}
	if missing != 0 {
		p.add(c.name, "%d of %d answered questions never reached ClickHouse: the spool of a node or of the hub did not drain", missing, len(asked))
	}
	if twice != 0 {
		p.add(c.name, "%d questions are counted twice", twice)
	}
	var ids []string
	for id := range tenants {
		ids = append(ids, id)
	}
	if len(ids) != 1 || slices.Contains(adoptSeeded, ids[0]) {
		p.add(c.name, "the questions of one customer are stored for the tenants %v", ids)
	}
}

// judgeAdoptPolicy: a rule the customer adds after the case, in the session from before, reaches both nodes.
func judgeAdoptPolicy(p *problems, c adoptCase, rows [][]string) {
	got := map[string][]string{}
	for _, r := range rows {
		if len(r) == 5 {
			got[r[0]+" "+r[1]] = r[2:]
		}
	}
	for _, node := range adoptNodeNames {
		if v := got[node+" before"]; len(v) != 3 || v[0] != "NOERROR" || v[1] != adoptAllowed {
			p.add(c.name, "before the new rule %s answered %v, want NOERROR %s: it proves nothing about the change", node, v, adoptAllowed)
		}
		v := got[node+" after"]
		if len(v) != 3 || v[0] != "NOERROR" || v[1] != adoptBlocked {
			p.add(c.name, "%s did not take the new rule: %v", node, v)
			continue
		}
		if s, err := strconv.Atoi(v[2]); err != nil || s > adoptPolicyTake {
			p.add(c.name, "%s took %q s to answer by the new rule, want at most %d", node, v[2], adoptPolicyTake)
		}
	}
}

// judgeAdoptTime: after the case each node has the panel as its one time source, selected and reached, with NTS keys of an
// exchange made just now (p7-panel-convert 13, acceptance 2). A node that lost it goes on serving and nothing else shows it: the
// run commits with a warning alone (6.3, step 10). The rows are chrony's own CSV after the node's name: of a source its mode,
// state, address, stratum, poll and reach; of its authentication the address, mode, key id, key type, key length, seconds since
// the key exchange, attempts, NAKs and cookies.
func judgeAdoptTime(p *problems, c adoptCase, rows [][]string) {
	for _, node := range adoptNodeNames {
		var sources, auth [][]string
		for _, r := range rows {
			switch {
			case len(r) > 7 && r[0] == node && r[1] == "source":
				sources = append(sources, r[2:])
			case len(r) > 10 && r[0] == node && r[1] == "auth":
				auth = append(auth, r[2:])
			}
		}
		if len(sources) != 1 || sources[0][0] != "^" || sources[0][1] != "*" || sources[0][2] != adoptPanel || sources[0][5] == "0" {
			p.add(c.name, "%s does not take its time from the panel: chrony's sources are %v", node, sources)
		}
		if len(auth) != 1 || auth[0][0] != adoptPanel || auth[0][1] != "NTS" {
			p.add(c.name, "%s does not authenticate the panel's time: %v", node, auth)
			continue
		}
		key, errKey := strconv.Atoi(auth[0][2])
		age, errAge := strconv.ParseInt(auth[0][5], 10, 64)
		cookies, errCookies := strconv.Atoi(auth[0][8])
		if errKey != nil || errAge != nil || errCookies != nil || key < 1 || age > adoptKeyAge || cookies < 1 {
			p.add(c.name, "%s made no new key exchange with the panel: %v", node, auth[0])
		}
	}
}

func judgeAdoptNodes(p *problems, c adoptCase, l *labRun, probe [][]string) {
	dir := "adopt/" + c.name + "/"
	closed, first, last := adoptClosed(probe)
	if limit := adoptClosedLimit(c); limit != 0 && closed > limit {
		p.add(c.name, "the panel was closed for %d s, want at most %d", closed, limit)
	}
	dns := l.d.rows(dir + "dns.tsv")
	judgeAdoptDNS(p, c, dns, first, last)
	if !adoptAfter[c.name] {
		return
	}
	judgeAdoptLogin(p, c, l.d.rows(dir+"login.tsv"))
	judgeAdoptAnalytics(p, c, dns, l.d.rows(dir+"ch.tsv"))
	judgeAdoptPolicy(p, c, l.d.rows(dir+"policy.tsv"))
	judgeAdoptTime(p, c, l.d.rows(dir+"time.tsv"))
}
