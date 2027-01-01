package vmlab

// What the judge of `nodesfirst` holds of the changed node and of the questions the prober does not ask, before and after
// each change (p6-ops 11.6.1): env.tsv, asks.tsv, cold.tsv and bp.tsv of an upgrade or a way back.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	nfWhens = []string{"before", "after"}
	// nfImage is a directory of a config's image, named by the sequence of the panel's log: how many there are and their
	// names follow the panel's changes, so they are held to their shape and not compared (b6-nodechk.sh, IMG and IMGTMP).
	nfImage    = regexp.MustCompile(`^/var/lib/ctrlz/image/[0-9]{20}(\.[0-9]+)? `)
	nfImageTmp = regexp.MustCompile(`^/var/lib/ctrlz/image/\.[0-9]{20}(\.[0-9]+)?\.tmp-[0-9a-f]{12}([ /]|$)`)
	nfMemUnits = []string{"ctrlz-dns", "ctrlz-unbound", "ctrlz-unbound-free"}
	// The units whose states and limits are read: the two Xray slots (NF_SLOTS), and every unit of NF_UNITS with them.
	nfSlotNames = []string{"ctrlz-xray@a", "ctrlz-xray@b"}
	nfUnitNames = []string{"ctrlz-agent", "ctrlz-dns", "ctrlz-proxy", "ctrlz-block", "ctrlz-xrayctl", "ctrlz-unbound", "ctrlz-unbound-free", "chrony",
		"ctrlz-xray@a", "ctrlz-xray@b"}
)

// nfImageMode is what every image directory has in both releases (packaging/dirs.conf).
const nfImageMode = " ctrlz-agent:ctrlz 2750"

// nfDirs are the directories of /var/lib/ctrlz that a change adds to the node or takes from it, by name. Anything else is a
// failure. The listening sockets, the nft ruleset and the time source have no expected difference: the Node's history from
// a7a5d8d to ac31156 adds no listener in packaging/ (the upgrade's path and service units of 84c8381 listen on nothing)
// and does not touch internal/agent/nft.
type nfDirs struct {
	added, removed []string
}

// nfStore is the agent's store of one node bundle, which the night's ship makes and the kit's way back removes: the line the
// kit's own list of expected differences names.
func nfStore(version string) string {
	return "/var/lib/ctrlz/bundles/node/" + version + " ctrlz-agent:ctrlz 700"
}

const (
	// The request directory of the node's own upgrade: new in the release (packaging/dirs.conf, Node 84c8381, P7 C2). The
	// way back removes no directory (apply.sh), so a node gains it with its first upgrade only. The same commit opens
	// /var/lib/ctrlz-upgrade to group ctrlz (0710), which is outside what the kit compares.
	nfUpgradeDir = "/var/lib/ctrlz/upgrade ctrlz-agent:ctrlz 700"
)

// nfEnv is env.tsv of a case: the values of "WHEN KIND" of one node, in their order.
func nfEnv(l *labRun, name, node string) map[string][]string {
	got := map[string][]string{}
	for _, r := range l.d.rows("adopt/" + name + "/env.tsv") {
		if len(r) >= 4 && r[0] == node {
			got[r[1]+" "+r[2]] = append(got[r[1]+" "+r[2]], strings.Join(r[3:], "\t"))
		}
	}
	return got
}

// nfOnly is the first of each list that the other does not hold.
func nfOnly(a, b []string) (onlyA, onlyB []string) {
	for _, v := range a {
		if !slices.Contains(b, v) {
			onlyA = append(onlyA, v)
		}
	}
	for _, v := range b {
		if !slices.Contains(a, v) {
			onlyB = append(onlyB, v)
		}
	}
	return onlyA, onlyB
}

// nfEnvCheck says what the changed node is held against.
type nfEnvCheck struct {
	// base is the case whose rows of before its change are the node as it was before the upgrade: the case itself for an
	// upgrade, the upgrade's case for a way back, which the night's kit judges against the same record (b6-nodechk.sh).
	base string
	dirs nfDirs
	// back: a way back. The node runs the old release again, every limit is as it was and the upgrade units are off.
	back bool
	// kept: the numbers of the copies an upgrade keeps, the old one and the new one.
	kept []string
	// journal: the journal since the change was read.
	journal bool
}

// judgeNFEnv: the changed node's table stands still, both Unbounds are configured as its release does it, its units have the
// limits they must, its Xray slots are in the states they were in, its upgrade units are as its release leaves them, it
// listens on what it listened on, holds the same nft ruleset, the same directories but for the named ones, takes its time
// from the panel, stays within its memory limits with no OOM kill, and its journal holds none of the kit's patterns. What else
// the kit reads is judgeNFSame and, after an upgrade, judgeNFUpgraded.
func judgeNFEnv(p *problems, name, node string, l *labRun, check nfEnvCheck) {
	base, now := nfEnv(l, check.base, node), nfEnv(l, name, node)
	env := map[string][]string{}
	for _, kind := range []string{"listen", "nft", "dir", "chrony", "mem", "unit", "slot", "table", "unbound", "upgrade", "journal", "jline",
		"upgradedir", "keepdir", "kept", "pending", "xfile", "restore", "xallow", "pkg", "user", "corrupt", "spoolbad", "memkb", "dnsenv"} {
		env["before "+kind], env["after "+kind] = base["before "+kind], now["after "+kind]
	}
	for _, kind := range []string{"listen", "nft", "dir", "chrony", "mem", "unit", "slot", "table", "unbound", "upgrade"} {
		for _, when := range nfWhens {
			if len(env[when+" "+kind]) == 0 {
				p.add(name, "nothing was read of the %s of %s %s the change", kind, node, when)
				return
			}
		}
	}
	isNew := !check.back
	if v := env["after table"]; len(v) != 1 || v[0] != "steady" {
		p.add(name, "the table of %s did not stand still after the change: %q", node, v)
	}
	judgeNFUnbound(p, name, node, env["after unbound"], isNew)
	judgeNFUnits(p, name, node, env, check.back)
	judgeNFSlots(p, name, node, env)
	judgeNFUpgradeUnits(p, name, node, env["after upgrade"], isNew)
	judgeNFSame(p, name, node, env)
	if isNew {
		judgeNFUpgraded(p, name, node, env, check.kept)
	}

	gone, came := nfOnly(env["before listen"], env["after listen"])
	if len(gone)+len(came) != 0 {
		p.add(name, "%s does not listen as before: gone %q, new %q", node, gone, came)
	}
	if !slices.Equal(env["before nft"], env["after nft"]) {
		gone, came = nfOnly(env["before nft"], env["after nft"])
		p.add(name, "the nft ruleset of %s changed: gone %q, new %q", node, gone, came)
	}
	judgeNFDirs(p, name, node, env, check.dirs)

	for _, when := range nfWhens {
		src := env[when+" chrony"]
		if len(src) != 1 || !strings.HasPrefix(src[0], adoptPanel+" ") {
			p.add(name, "%s has not selected the panel's time %s the change: %q", node, when, src)
		}
	}
	if !slices.Equal(env["before chrony"], env["after chrony"]) {
		p.add(name, "the time source of %s is %q after the change and was %q", node, env["after chrony"], env["before chrony"])
	}

	for _, when := range nfWhens {
		for _, unit := range nfMemUnits {
			judgeNFMemory(p, name, node, unit, when, env[when+" mem"], isNew && when == "after" && unit == "ctrlz-dns")
		}
	}

	if !check.journal {
		return
	}
	journal := env["after journal"]
	if len(journal) != 1 || journal[0] != "0 0 0" {
		first := ""
		if lines := env["after jline"]; len(lines) != 0 {
			first = lines[0]
		}
		p.add(name, "the journal of %s since the change holds %q lines of the kit's patterns (serving, hub data, spool), want \"0 0 0\": %s", node, journal, first)
	}
}

// nfByFirst is the rows "NAME A B..." by their name.
func nfByFirst(rows []string) map[string][]string {
	got := map[string][]string{}
	for _, r := range rows {
		if f := strings.Fields(r); len(f) != 0 {
			got[f[0]] = f[1:]
		}
	}
	return got
}

// judgeNFUnbound: the new release renders both configurations with extended statistics, and the old one refuses a
// configuration that says so (b6-nodechk.sh, UNBOUND_CONF).
func judgeNFUnbound(p *problems, name, node string, rows []string, isNew bool) {
	want := "no"
	if isNew {
		want = "yes"
	}
	got := nfByFirst(rows)
	for _, conf := range []string{"identified", "free"} {
		if v := got[conf]; len(v) != 1 || v[0] != want {
			p.add(name, "%s.conf of %s says extended-statistics %q after the change, want %q", conf, node, v, want)
		}
	}
}

// judgeNFUnits: the two releases differ in one limit, the MemoryMax of ctrlz-dns (packaging/systemd). After a way back that
// one is the old again too.
func judgeNFUnits(p *problems, name, node string, env map[string][]string, back bool) {
	before, after := nfByFirst(env["before unit"]), nfByFirst(env["after unit"])
	for _, unit := range nfUnitNames {
		b, a := before[unit], after[unit]
		if len(b) != 2 || len(a) != 2 {
			p.add(name, "MemoryMax and OOMScoreAdjust of %s of %s were not read before and after the change: %q, %q", unit, node, b, a)
			continue
		}
		if a[0] != b[0] && (back || unit != "ctrlz-dns") {
			p.add(name, "MemoryMax of %s of %s is %s after the change and was %s before the upgrade", unit, node, a[0], b[0])
		}
		if a[1] != b[1] {
			p.add(name, "OOMScoreAdjust of %s of %s is %s after the change and was %s before the upgrade", unit, node, a[1], b[1])
		}
	}
}

// judgeNFSlots: each Xray slot is in the state it was in (b6-nodechk.sh waits for that before it compares anything), and one of
// the two ran before the change: a node with Xray installed keeps one up, with a config or with none, and two empty readings
// would compare equal.
func judgeNFSlots(p *problems, name, node string, env map[string][]string) {
	before, after := nfByFirst(env["before slot"]), nfByFirst(env["after slot"])
	running := 0
	for _, slot := range nfSlotNames {
		if slices.Equal(before[slot], []string{"active"}) {
			running++
		}
	}
	if running != 1 {
		p.add(name, "%d Xray slots of %s were active before the change, want 1", running, node)
	}
	for _, slot := range nfSlotNames {
		b, a := before[slot], after[slot]
		if len(b) != 1 || len(a) != 1 || a[0] != b[0] {
			p.add(name, "the Xray slot %s of %s is %q after the change and was %q before the upgrade", slot, node, a, b)
		}
	}
}

// judgeNFUpgradeUnits: the new release leaves the path unit of the node's own upgrade watching and its service idle; the old
// one has nothing behind them, and after a way back they are neither enabled nor active.
func judgeNFUpgradeUnits(p *problems, name, node string, rows []string, isNew bool) {
	got := nfByFirst(rows)
	for _, unit := range []string{"ctrlz-upgrade.path", "ctrlz-upgrade.service"} {
		v := got[unit]
		if len(v) != 2 {
			p.add(name, "the state of %s of %s was not read after the change: %q", unit, node, v)
			continue
		}
		enabled, active := v[0], v[1]
		switch {
		case !isNew && (strings.HasPrefix(enabled, "enabled") || active != "inactive"):
			p.add(name, "%s of %s is %s and %s after the way back, want neither enabled nor active", unit, node, enabled, active)
		case isNew && unit == "ctrlz-upgrade.path" && (enabled != "enabled" || active != "active"):
			p.add(name, "%s of %s is %s and %s after the upgrade, want enabled and active", unit, node, enabled, active)
		case isNew && unit == "ctrlz-upgrade.service" && active != "inactive":
			p.add(name, "%s of %s is %s after the upgrade, want inactive", unit, node, active)
		}
	}
}

func judgeNFDirs(p *problems, name, node string, env map[string][]string, want nfDirs) {
	var other [2][]string
	for i, when := range nfWhens {
		images := 0
		for _, d := range env[when+" dir"] {
			switch {
			case nfImageTmp.MatchString(d):
			case nfImage.MatchString(d):
				images++
				if !strings.HasSuffix(d, nfImageMode) {
					p.add(name, "an image directory of %s is not%s: %s", node, nfImageMode, d)
				}
			default:
				other[i] = append(other[i], d)
			}
		}
		if images < 1 || images > 3 {
			p.add(name, "%s has %d image directories %s the change, want 1 to 3", node, images, when)
		}
	}
	removed, added := nfOnly(other[0], other[1])
	for _, d := range added {
		if !slices.Contains(want.added, d) {
			p.add(name, "%s has a directory it must not have after the change: %s", node, d)
		}
	}
	for _, d := range removed {
		if !slices.Contains(want.removed, d) {
			p.add(name, "%s lost a directory in the change: %s", node, d)
		}
	}
	for _, d := range want.added {
		if !slices.Contains(added, d) {
			p.add(name, "the change did not give %s the directory %s", node, d)
		}
	}
	for _, d := range want.removed {
		if !slices.Contains(removed, d) {
			p.add(name, "the change left %s the directory %s", node, d)
		}
	}
}

// judgeNFMemory: one row "UNIT PEAK MAX OOM_KILL" of the unit, with no OOM kill. bounded says the unit must have a limit, as
// ctrlz-dns of the new release has (MemoryMax), and must have stayed within it.
func judgeNFMemory(p *problems, name, node, unit, when string, rows []string, bounded bool) {
	var f []string
	for _, r := range rows {
		if v := strings.Fields(r); len(v) == 4 && v[0] == unit {
			f = v
		}
	}
	if f == nil {
		p.add(name, "the memory of %s of %s was not read %s the change", unit, node, when)
		return
	}
	peak, err := strconv.ParseUint(f[1], 10, 64)
	limit, limitErr := strconv.ParseUint(f[2], 10, 64)
	if err != nil || peak == 0 || (limitErr != nil && f[2] != "max") {
		p.add(name, "the memory of %s of %s %s the change reads peak %q and max %q", unit, node, when, f[1], f[2])
		return
	}
	if f[3] != "0" {
		p.add(name, "%s of %s was killed for memory %q times (%s the change)", unit, node, f[3], when)
	}
	if bounded && (limitErr != nil || peak > limit) {
		p.add(name, "%s of %s of the new release has MemoryMax %s and a peak of %d: want a limit that holds it", unit, node, f[2], peak)
	}
}

// nfIsNew says, from the facts of a change, whether the node ran the new release then: it holds another binary than the one
// the nodes started with.
func nfIsNew(p *problems, name, node, when string, facts map[string]string, oldSHA string) bool {
	sha := facts[node+"_"+when+"_sha"]
	if len(sha) != 64 {
		p.add(name, "the facts do not say which binary %s ran %s the change: %q", node, when, sha)
	}
	return sha != oldSHA
}

// judgeNFAsks: before and after the change, each node answered DoQ and DoH3 as the policy says, and its own names as each
// release does: a name of the zone that is no Endpoint's takes the Endpoint from the DoH path and is REFUSED over DoT; the
// machine's name is answered over DoH by the old release and with 421 by the new one (Node 1435ac2), and REFUSED over DoT.
func judgeNFAsks(p *problems, name string, l *labRun, facts map[string]string, oldSHA string, whens []string) {
	got := map[string][]string{}
	for _, r := range l.d.rows("adopt/" + name + "/asks.tsv") {
		if len(r) != 5 {
			p.add(name, "a row of asks.tsv has %d fields", len(r))
			continue
		}
		key := r[0] + " " + r[1] + " " + r[2]
		got[key] = append(got[key], r[3]+" "+r[4])
	}
	blocked, allowed := "NOERROR "+adoptBlocked, "NOERROR "+adoptAllowed
	for _, when := range whens {
		for _, node := range adoptNodeNames {
			byName := blocked
			if nfIsNew(p, name, node, when, facts, oldSHA) {
				byName = "HTTP421 -"
			}
			for _, q := range []struct{ id, want string }{
				{"doq-blk", blocked}, {"doq-ok", allowed}, {"doh3-blk", blocked}, {"doh3-ok", allowed},
				{"doh-own", blocked}, {"doh-node", byName}, {"dot-own", "REFUSED -"}, {"dot-node", "REFUSED -"},
			} {
				v := got[when+" "+node+" "+q.id]
				if len(v) != 1 || v[0] != q.want {
					p.add(name, "%s the change, %s of %s answered %q, want %q", when, q.id, node, v, q.want)
				}
			}
		}
	}
}

// nfByPort is the rows of cold.tsv or bp.tsv by "WHEN NODE PORT" of the first address of each answer, or of the address
// that was only tried.
func nfByPort(p *problems, name, file string, l *labRun) map[string]nfTry {
	got := map[string]nfTry{}
	for _, r := range l.d.rows("adopt/" + name + "/" + file) {
		if len(r) < 2 {
			p.add(name, "a row of %s has %d fields", file, len(r))
			continue
		}
		if t, ok := nfTries(p, name, file, r[2:]); ok && t.listed <= 1 {
			got[r[0]+" "+r[1]+" "+t.port] = t
		}
	}
	return got
}

// judgeNFCold: a connection with no grant is closed at the proxy of each node on 443 and on 80 at every time of whens, and
// the same way before and after.
func judgeNFCold(p *problems, name string, l *labRun, whens []string) {
	got := nfByPort(p, name, "cold.tsv", l)
	for _, node := range adoptNodeNames {
		for _, port := range []string{"443", "80"} {
			for _, when := range whens {
				t, ok := got[when+" "+node+" "+port]
				if !ok || t.addr != nfProxy(l, node) || (t.result != reachedClosed && t.result != reachedTimeout) {
					p.add(name, "%s the change, port %s of the proxy of %s gave a connection with no grant %q at %q, want it closed", when, port, node, t.result, t.addr)
				}
			}
			if b, a := got["before "+node+" "+port].result, got["after "+node+" "+port].result; b != a && slices.Contains(whens, "before") {
				p.add(name, "port %s of the proxy of %s treats a connection with no grant differently after the change: %q before, %q after", port, node, b, a)
			}
		}
	}
}

// The words of `faulttool through` for a connection that nothing answered.
const (
	reachedClosed  = "closed"
	reachedTimeout = "timeout"
)

// judgeNFBlock: before and after the change, each node answers a blocked name of the block page's Endpoint with its own
// proxy first, and port 80 there shows our block page: the tenant's own one (page), or Ctrl Z's default one, which both
// releases show for an hour after ctrlz-dns starts (p4b-proxy 4.1), so after every change of this run. The page is there
// within nfPageLimit of the answer: the grant goes with the answer.
func judgeNFBlock(p *problems, name string, l *labRun, whens []string) {
	got := nfByPort(p, name, "bp.tsv", l)
	for _, node := range adoptNodeNames {
		for _, when := range whens {
			t, ok := got[when+" "+node+" 80"]
			if !ok || t.listed != 1 || t.rcode != "NOERROR" || t.addr != nfProxy(l, node) || t.result != "page" && t.result != "default" {
				p.add(name, "%s the change, %s did not show the block page at its own proxy: answer %q, %q at %q", when, node, t.rcode, t.result, t.addr)
			} else if t.ms > nfPageLimit {
				p.add(name, "%s the change, %s showed the block page %d ms after the answer, want at most %d", when, node, t.ms, nfPageLimit)
			}
		}
	}
}
