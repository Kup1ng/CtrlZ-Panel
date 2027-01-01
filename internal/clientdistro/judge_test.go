package clientdistro

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The verdicts of the distribution test are pure functions of text and counters, so each one is proved to fail on the
// break it exists for (judge_selftest_test.go) without a container.

// judgePrimaryFirst says whether a healthy pair of nodes was used the way the spec wants: the main address took every
// query of the mode in use, the fallback none, and nothing went over the other encrypted transport.
func judgePrimaryFirst(mode string, c labCounts) []string {
	used, other := c.DoT, c.DoH
	if mode == "doh" {
		used, other = c.DoH, c.DoT
	}
	var p []string
	if used[primaryNode] == 0 {
		p = append(p, "the primary node got no query: the client never used the main address")
	}
	if used[fallbackNode] != 0 {
		p = append(p, fmt.Sprintf("the fallback node got %d queries while the primary was healthy: the main address is not first", used[fallbackNode]))
	}
	if other[primaryNode]+other[fallbackNode] != 0 {
		p = append(p, "a query went over the transport of the other mode")
	}
	if c.BadPath[primaryNode]+c.BadPath[fallbackNode] != 0 {
		p = append(p, "a DNS over HTTPS request used a path that is not the one of the setup code")
	}
	return p
}

// judgeInstallCheck judges what the machine sent while the install ran (the start of the service and the script's own
// check). In DoH mode dnscrypt-proxy reads the round-trip time and the TLS version of every static stamp when it starts,
// by a test query, so the fallback node may be asked then although the main address is first; that probe is the
// client's start-up and not its choice of a server, so only the six queries after the reset (judgePrimaryFirst) hold the
// fallback to none. Everything else stays strict: the primary was asked, no plain query, no other transport, no wrong path.
func judgeInstallCheck(mode string, c labCounts) []string {
	if mode == "doh" {
		c.DoH[fallbackNode] = 0
	}
	return append(judgePrimaryFirst(mode, c), judgeNoPlain(c)...)
}

// judgeResolvedRestored reads `resolvectl status` once the script is gone (or has undone a failed install): none of the
// servers it can have written, the two nodes of DoT and the two loopback clients of DoH, may still be there.
func judgeResolvedRestored(status string, addr [2]string) []string {
	var p []string
	for _, a := range []string{addr[primaryNode], addr[fallbackNode], "127.0.53.53", "127.0.53.54"} {
		if strings.Contains(status, a) {
			p = append(p, "resolved still names "+a)
		}
	}
	return p
}

// judgeNoPlain says whether the plain servers stayed silent: a client that fell back to plain DNS, even once, even for a
// probe, shows here.
func judgeNoPlain(c labCounts) []string {
	if n := c.Plain[primaryNode] + c.Plain[fallbackNode]; n != 0 {
		return []string{fmt.Sprintf("%d queries reached a plain DNS server: the client fell back to plain text", n)}
	}
	return nil
}

// judgeNoEncryptedQuery says whether no query was ever sent to an encrypted service: with a wrong certificate the
// handshake may reach the node, and a client that checks the certificate sends nothing after it.
func judgeNoEncryptedQuery(c labCounts) []string {
	if n := c.DoT[0] + c.DoT[1] + c.DoH[0] + c.DoH[1]; n != 0 {
		return []string{fmt.Sprintf("%d queries reached an encrypted service whose certificate the client must refuse", n)}
	}
	return nil
}

// judgeSnapshots compares the footprint of the script before an install and after the uninstall (or the undo of a failed
// one): any line on one side only is a leftover or a lost file.
func judgeSnapshots(before, after string) []string {
	if before == after {
		return nil
	}
	b, a := lineSet(before), lineSet(after)
	var p []string
	for _, l := range sortedKeys(a) {
		if !b[l] {
			p = append(p, "left behind: "+l)
		}
	}
	for _, l := range sortedKeys(b) {
		if !a[l] {
			p = append(p, "lost: "+l)
		}
	}
	if len(p) == 0 {
		p = append(p, "the snapshots differ in the number of equal lines")
	}
	return p
}

func lineSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		m[l] = true
	}
	return m
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// judgeSecret says whether the secret of the setup code is in any of the texts a machine shows: the output of the
// script, the process list, the unit as systemd shows it, the journal. The names are the places, never the secret.
func judgeSecret(secret string, places map[string]string) []string {
	var p []string
	for _, name := range sortedStringKeys(places) {
		if strings.Contains(places[name], secret) {
			p = append(p, "the DoH path token is in "+name)
		}
	}
	return p
}

func sortedStringKeys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// listenerAllowed are the local addresses a machine with the script installed may listen on for port 53: the stubs of
// systemd-resolved (127.0.0.53, and from v255 also 127.0.0.54, the stub that skips DNSSEC and the cache) and the two DoH
// clients of the script (127.0.53.53 for the main address, 127.0.53.54 for the fallback). Anything wider than a loopback address stays refused.
var listenerAllowed = map[string]bool{
	"127.0.0.53": true, "127.0.0.53%lo": true,
	"127.0.0.54": true, "127.0.0.54%lo": true,
	"127.0.53.53": true, "127.0.53.54": true,
}

// judgeListeners reads `ss -H -lntu` and fails for a listener on port 53 that is not allowed, so the DoH client is on its
// loopback address and nowhere wider.
func judgeListeners(ss string) []string {
	var p []string
	found := map[string]bool{}
	for _, line := range strings.Split(ss, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 || local[i+1:] != "53" {
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		found[addr] = true
		if !listenerAllowed[addr] {
			p = append(p, "a listener on port 53 that the script must not open: "+local)
		}
	}
	for _, want := range []string{"127.0.53.53", "127.0.53.54"} {
		if !found[want] {
			p = append(p, "nothing listens on "+want+":53")
		}
	}
	return p
}

// dohSupported is the rule of the script (check_doh_version): dnscrypt-proxy 2.1 or newer, and a version nobody can read
// is let through, because the check at the end of the install decides then.
func dohSupported(version string) bool {
	v := strings.TrimSpace(version)
	if i := strings.IndexAny(v, " \t\n"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return true
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 2 || (major == 2 && minor >= 1)
}

var ipv4Token = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`)

// answerNode reads the output of `resolvectl query` and says which node's address it holds: the lab's nodes answer with
// their own address, so the answer names the node. -1 is an output with neither.
func answerNode(out string, addr [2]string) int {
	for _, tok := range ipv4Token.FindAllString(out, -1) {
		for i, a := range addr {
			if tok == a {
				return i
			}
		}
	}
	return -1
}

// decodeCode reads a setup code the way the script does.
func decodeCode(code string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(code, "="))
	return string(b), err
}

// codeChars is the character set the script allows in a setup code's JSON (parse_code).
var codeChars = regexp.MustCompile(`^[A-Za-z0-9 .:,"{}_/+=\\-]*$`)

// checkCodeShape holds the lab to the format of O12 (p6-ops 9.9 as built): one line, only the known keys, each once, a
// ca_pem whose only backslashes are the line ends. The script refuses anything else, so a lab that drifted would make
// every install of the real run fail for a reason that is not the script's.
func checkCodeShape(doc string, doh bool, cfg labConfig) error {
	if strings.ContainsAny(doc, "\n\r") {
		return fmt.Errorf("the code is not one line")
	}
	if !codeChars.MatchString(doc) {
		return fmt.Errorf("the code has a character the script refuses")
	}
	want := []string{"v", "host", "primary", "fallback", "ca_pem"}
	if doh {
		want = append(want, "doh_path")
	}
	keys := regexp.MustCompile(`"([a-z_]+)":`).FindAllStringSubmatch(doc, -1)
	var got []string
	for _, k := range keys {
		got = append(got, k[1])
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		return fmt.Errorf("keys %v, want %v", got, want)
	}
	m := regexp.MustCompile(`"ca_pem":"([^"]*)"`).FindStringSubmatch(doc)
	if m == nil || strings.Contains(strings.ReplaceAll(m[1], `\n`, ""), `\`) {
		return fmt.Errorf("ca_pem is not a PEM with backslash-n line ends")
	}
	if !strings.Contains(doc, `"host":"`+cfg.Host+`"`) {
		return fmt.Errorf("the host is not the lab's")
	}
	return nil
}

// redactToken is a code with the token hidden, for a failure message.
func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "<token>")
}

// judgeUnprivileged reads the Uid, Gid and Cap lines of /proc/<pid>/status of a DoH client's main process and says whether it is
// the unprivileged shape the security review of T-367 asks for: no id of 0 anywhere (real, effective, saved, file system), a
// capability set of exactly CAP_NET_BIND_SERVICE (bit 10) in the effective, permitted and ambient sets and in the bounding set.
// A client that runs as root reads every root-owned 0600 file as their owner, with no capability at all.
func judgeUnprivileged(status string) []string {
	const bindService = "0000000000000400"
	var p []string
	seen := map[string]bool{}
	for _, line := range strings.Split(status, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		seen[key] = true
		switch key {
		case "Uid", "Gid":
			if len(f) != 4 {
				p = append(p, fmt.Sprintf("%s line is %q, want four ids", key, strings.TrimSpace(rest)))
				continue
			}
			for _, id := range f {
				if id == "0" {
					p = append(p, fmt.Sprintf("the %s of the process is 0 (%s): the client runs as root", strings.ToLower(key), strings.TrimSpace(rest)))
					break
				}
			}
		case "CapEff", "CapPrm", "CapAmb", "CapBnd":
			if len(f) != 1 || f[0] != bindService {
				p = append(p, fmt.Sprintf("%s is %q, want %s (CAP_NET_BIND_SERVICE only)", key, strings.TrimSpace(rest), bindService))
			}
		}
	}
	for _, k := range []string{"Uid", "Gid", "CapEff", "CapPrm", "CapAmb", "CapBnd"} {
		if !seen[k] {
			p = append(p, "no "+k+" line in the status of the process")
		}
	}
	return p
}

// skippedDoH lists the distributions whose DoH scenarios are a refusal and a skip, with the reason of the row, and the ones that
// run them. A distribution that moves from one list to the other is a change of the table that the next test sees.
func skippedDoH(ds []distro) (skipped map[string]string, exercised []string) {
	skipped = map[string]string{}
	for _, d := range ds {
		switch {
		case d.NoDnscrypt != "":
			skipped[d.ID] = d.NoDnscrypt
		case d.DohFloorSkip != "":
			skipped[d.ID] = d.DohFloorSkip
		default:
			exercised = append(exercised, d.ID)
		}
	}
	return skipped, exercised
}
