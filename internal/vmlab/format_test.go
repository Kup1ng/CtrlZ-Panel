package vmlab

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// This package is the judge of the offline lab of p6-ops 11.5 and 11.6 (scripts/vmlab/vmlab.sh runs the machines and
// collects logs; these tests decide). The script and the judge meet at one directory of plain text files, the log
// directory. Every verdict here is a pure function of the text of one or two of those files, so each is proved to fail on
// the break it exists for (judge_selftest_test.go) without a machine, and TestVMLab only reads the real directory and
// asks them all.
//
// Why the files are text and not JSON: the script is shell, and a line of tab-separated words is what shell writes without
// a quoting bug. Why every verdict reads a file the script wrote and never asks a machine: a judge that could reach the
// lab could repair what it found, and the log directory is also what the owner reads after a failed run.

// The names of the files of the log directory, relative to it. scripts/vmlab/vmlab.sh writes exactly these.
const (
	fileMeta        = "meta.env"
	fileSteps       = "steps.tsv"
	fileDrops       = "outside/drop.log"
	fileAllow       = "outside/allow.tsv"
	fileRootHints   = "outside/root.hints"
	fileGlue        = "outside/glue.tsv"
	fileInstall     = "install/first.tsv"
	fileRepeat      = "install/repeat.tsv"
	fileImagesAPI   = "install/images-api.txt"
	fileHeld        = "install/held.tsv"
	fileCertApply   = "install/cert-apply.tsv"
	fileCertRenew   = "install/cert-renew.tsv"
	fileTimers      = "install/backup-timers.tsv"
	fileIPv6        = "ipv6.tsv"
	fileEnrolIP     = "enrolip.tsv"
	fileL13         = "l13.tsv"
	fileL13Spoof    = "l13/spoof.tsv"
	fileL13Sources  = "l13/identified.tsv"
	fileL13Ruleset  = "l13/ruleset.nft"
	fileL13Accept   = "l13/accept.tsv"
	fileL13UDP      = "l13/udp.tsv"
	fileProtocols   = "protocols.tsv"
	fileExpectPorts = "listeners/expect.tsv"
	fileHostFilter  = "hostfilter.tsv"
	fileLinuxDoT    = "linux-dot.tsv"
	fileImport      = "import.tsv"
	fileRotation    = "rotation.tsv"
	fileRotRefusals = "rotation-refusals.tsv"
	fileUnbound     = "unbound.tsv"
	fileUnboundRuns = "upgrade/unbound-procs.tsv"
	fileUpReleases  = "upgrade/releases.tsv"
	fileUpPanel     = "upgrade/panel.tsv"
	fileUpProbes    = "upgrade/probes.tsv"
	fileUpCut       = "upgrade/cut.tsv"
	fileUpCutProbes = "upgrade/cut-probes.tsv"
	fileUpPairMoves = "upgrade/pair-moves.tsv"
	fileUpIso       = "upgrade/isolated.tsv"
	fileUpIsoProbes = "upgrade/isolated-probes.tsv"
	fileUpIsoMoves  = "upgrade/isolated-moves.tsv"
	fileAdminTerm   = "admin-term.tsv"
	fileReboot      = "reboot.tsv"
	fileRebootAfter = "reboot-after.tsv"
	fileDoctorRC    = "doctor.rc"
	fileDoctorOut   = "doctor.txt"
	fileSoakProbes  = "soak/probes.tsv"
	fileSoakBeat    = "soak/heartbeat.tsv"
	filePositive    = "positive.tsv"
	fileAlerts      = "alerts.tsv"
	fileFailover    = "power/primary.f1"
)

// The machines of the lab. The roles are the words of the files; a further scenario may have a third node (p6-ops 11.6.1).
const (
	rolePanel  = "panel"
	roleNode1  = "node1"
	roleNode2  = "node2"
	roleNode3  = "node3"
	roleClient = "client"
)

// isNodeRole says whether a role is one of the nodes, which have the allowances of 11.5 the panel and the client have not.
func isNodeRole(r string) bool { return r == roleNode1 || r == roleNode2 || r == roleNode3 }

// allRoles are the four machines of the run of 11.6, the scenario `base`.
var allRoles = []string{rolePanel, roleNode1, roleNode2, roleClient}

// stepOrder is the order of the script of 11.6. Steps the script runs in between (setup, teardown) may carry other names;
// these are the ones the verdict needs, each exactly once and in this order.
var stepOrder = []string{
	"boot", "canary-start", "check-fake-os", "install-panel", "install-nodes", "dashboards", "fingerprint", "install-repeat",
	"repeat-ways", "ipv6-fetch", "l13", "protocols", "listeners", "host-filter", "linux-dot", "import-kinds", "root-rotation",
	"upgrade-unbound", "power-off-panel", "power-off-primary", "reboot", "doctor", "backup", "cert-renew", "soak", "admin-verbs",
	"admin-term", "canary-end",
}

// protocols are the five of "all five protocols from the client" (shared contract 5.1: plain DNS and the four encrypted
// ones, DoT, DoH, DoQ and DoH3).
var protocols = []string{"plain", "dot", "doh", "doq", "doh3"}

// bundleKinds are the kinds a panel imports from a file (6.2). certs and images are reserved and refused (1.2).
var (
	importedKinds = []string{"filters", "services", "geoip", "dnsroot", "node", "xray", "unbound", "os_debs"}
	refusedKinds  = []string{"certs", "images"}
)

// problems collects what a verdict found, each line starting with the verdict's name so a red run says where to look.
type problems []string

func (p *problems) add(verdict, format string, a ...any) {
	*p = append(*p, verdict+": "+fmt.Sprintf(format, a...))
}

// meta is meta.env: KEY=VALUE lines, # comments. A key twice is a script bug and is refused, because the second would
// silently win.
type meta map[string]string

func parseMeta(text string) (meta, []string) {
	m := meta{}
	var p []string
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || k == "" {
			p = append(p, fmt.Sprintf("meta: line %d is not KEY=VALUE", i+1))
			continue
		}
		if _, dup := m[k]; dup {
			p = append(p, fmt.Sprintf("meta: %s is set twice", k))
		}
		m[k] = v
	}
	return m, p
}

func (m meta) int(key string) (int, bool) {
	n, err := strconv.Atoi(m[key])
	return n, err == nil
}

// addrs parses a comma list of addresses.
func (m meta) addrs(key string) ([]netip.Addr, error) {
	v := m[key]
	if v == "" {
		return nil, fmt.Errorf("%s is not set", key)
	}
	var out []netip.Addr
	for _, s := range strings.Split(v, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an address", key, s)
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// roleAddrs maps every address of a machine (ADDR_<role>) to its role; an address two roles share is refused.
func (m meta) roleAddrs(roles []string) (map[netip.Addr]string, []string) {
	out := map[netip.Addr]string{}
	var p []string
	for _, r := range roles {
		as, err := m.addrs("ADDR_" + r)
		if err != nil {
			p = append(p, "meta: "+err.Error())
			continue
		}
		for _, a := range as {
			if prev, dup := out[a]; dup {
				p = append(p, fmt.Sprintf("meta: %s is the address of both %s and %s", a, prev, r))
			}
			out[a] = r
		}
	}
	return out, p
}

// tsvRows splits a tab-separated file: blank lines and # comments are skipped, and trailing CR is dropped.
func tsvRows(text string) [][]string {
	var rows [][]string
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		rows = append(rows, strings.Split(l, "\t"))
	}
	return rows
}

// stepRow is one line of steps.tsv: name, ok|fail|skip, start and end as Unix seconds.
type stepRow struct {
	Name, Status string
	Start, End   int64
}

func parseSteps(text string) ([]stepRow, []string) {
	var out []stepRow
	var p []string
	for _, r := range tsvRows(text) {
		if len(r) != 4 {
			p = append(p, fmt.Sprintf("steps: a row has %d fields, want 4: %q", len(r), strings.Join(r, "|")))
			continue
		}
		s, e1 := strconv.ParseInt(r[2], 10, 64)
		e, e2 := strconv.ParseInt(r[3], 10, 64)
		if e1 != nil || e2 != nil {
			p = append(p, fmt.Sprintf("steps: %s has a time that is not a number", r[0]))
			continue
		}
		out = append(out, stepRow{Name: r[0], Status: r[1], Start: s, End: e})
	}
	return out, p
}

func stepByName(steps []stepRow, name string) (stepRow, bool) {
	for _, s := range steps {
		if s.Name == name {
			return s, true
		}
	}
	return stepRow{}, false
}

// dropRec is one packet the outside link of the lab logged and dropped.
type dropRec struct {
	At       float64 // Unix seconds
	Src, Dst netip.Addr
	Proto    string // lower case: tcp, udp, icmp, icmpv6, ...
	Port     int    // destination port, 0 for a protocol with none
}

func (d dropRec) String() string {
	return fmt.Sprintf("%s -> %s %s/%d", d.Src, d.Dst, d.Proto, d.Port)
}

var (
	reDropMark  = regexp.MustCompile(`VMLAB-OUT`)
	reDropAt    = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s`)
	reDropSrc   = regexp.MustCompile(`\bSRC=(\S+)`)
	reDropDst   = regexp.MustCompile(`\bDST=(\S+)`)
	reDropProto = regexp.MustCompile(`\bPROTO=(\S+)`)
	reDropDPT   = regexp.MustCompile(`\bDPT=(\d+)`)
)

// parseDrops reads the kernel log lines of the outside link (`journalctl -k -o short-unix`, the lines holding the mark
// VMLAB-OUT that nft's log statement writes). A line with the mark that cannot be read is a problem: a format change must
// not turn a violation into a line the judge skips.
func parseDrops(text string) ([]dropRec, []string) {
	var out []dropRec
	var p []string
	for i, l := range strings.Split(text, "\n") {
		if !reDropMark.MatchString(l) {
			continue
		}
		at := reDropAt.FindStringSubmatch(l)
		src, dst := reDropSrc.FindStringSubmatch(l), reDropDst.FindStringSubmatch(l)
		proto := reDropProto.FindStringSubmatch(l)
		if at == nil || src == nil || dst == nil || proto == nil {
			p = append(p, fmt.Sprintf("drops: line %d holds the mark and cannot be read", i+1))
			continue
		}
		t, _ := strconv.ParseFloat(at[1], 64)
		sa, e1 := netip.ParseAddr(src[1])
		da, e2 := netip.ParseAddr(dst[1])
		if e1 != nil || e2 != nil {
			p = append(p, fmt.Sprintf("drops: line %d has an address that does not parse", i+1))
			continue
		}
		port := 0
		if m := reDropDPT.FindStringSubmatch(l); m != nil {
			port, _ = strconv.Atoi(m[1])
		}
		out = append(out, dropRec{At: t, Src: sa.Unmap(), Dst: da.Unmap(), Proto: strings.ToLower(proto[1]), Port: port})
	}
	return out, p
}

// parseRootHints reads the root.hints file of the node (the dns-root-data package's): the addresses of the root servers,
// which are the one place a node may knock on without a configured reason (T-357, the live-root test).
func parseRootHints(text string) ([]netip.Addr, []string) {
	var out []netip.Addr
	var p []string
	seen := map[netip.Addr]bool{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, ";") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 4 || (f[len(f)-2] != "A" && f[len(f)-2] != "AAAA") {
			continue
		}
		a, err := netip.ParseAddr(f[len(f)-1])
		if err != nil {
			p = append(p, "hints: an address of the root hints does not parse")
			continue
		}
		if !seen[a.Unmap()] {
			seen[a.Unmap()] = true
			out = append(out, a.Unmap())
		}
	}
	return out, p
}

// parseGlue reads outside/glue.tsv: one address a line, the glue of the delegations of the run's root zone. A line that is no
// one address is refused, for the same reason a range in allow.tsv is.
func parseGlue(text string) ([]netip.Addr, []string) {
	var out []netip.Addr
	var p problems
	for _, r := range tsvRows(text) {
		a, err := netip.ParseAddr(r[0])
		if len(r) != 1 || err != nil || a.IsUnspecified() || a.IsMulticast() {
			p.add("glue", "%q is not one unicast address", strings.Join(r, " "))
			continue
		}
		out = append(out, a.Unmap())
	}
	return out, p
}

// sortedKeys is the keys of a set, sorted, for stable messages.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// series is a probe file: epoch, protocol, rcode, answer per line, as the script's probe loop writes it.
type probe struct {
	At     int64
	Proto  string
	Rcode  string
	Answer string
}

func parseProbes(text string) ([]probe, []string) {
	var out []probe
	var p []string
	for _, r := range tsvRows(text) {
		if len(r) < 3 {
			p = append(p, fmt.Sprintf("probes: a row has %d fields, want 4", len(r)))
			continue
		}
		t, err := strconv.ParseInt(r[0], 10, 64)
		if err != nil {
			p = append(p, "probes: a time is not a number")
			continue
		}
		pr := probe{At: t, Proto: r[1], Rcode: r[2]}
		if len(r) > 3 {
			pr.Answer = r[3]
		}
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out, p
}
