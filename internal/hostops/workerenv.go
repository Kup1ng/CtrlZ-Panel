package hostops

import (
	"net/netip"
	"sort"
	"strings"
)

// BlackholeResolver is the address that leaves the worker only Compose names when no resolver is pinned (TEST-NET-1, a member of
// the special set, so the forward goes nowhere). That is a failure of the run, not a working setup.
const BlackholeResolver = "192.0.2.53"

// WorkerDNSLines renders CTRLZ_WORKER_DNS1 to CTRLZ_WORKER_DNS3 of compose.env from the pinned resolvers (p6-ops 9.5): a missing
// second or third repeats the first, and with none all three are the blackhole. The pinned list is never read from the live
// resolv.conf, which systemd-resolved fills with whatever a DHCP server or router offers.
func WorkerDNSLines(resolvers []netip.Addr) (lines []string, pinned bool) {
	v := [3]string{BlackholeResolver, BlackholeResolver, BlackholeResolver}
	if len(resolvers) > 0 {
		pinned = true
		for i := range v {
			if i < len(resolvers) {
				v[i] = resolvers[i].String()
			} else {
				v[i] = resolvers[0].String()
			}
		}
	}
	lines = make([]string, len(v))
	for i := range v {
		lines[i] = "CTRLZ_WORKER_DNS" + string(rune('1'+i)) + "=" + v[i]
	}
	return lines, pinned
}

// InstallOwnedEnvKeys are the keys of compose.env that the install writes for the host it runs on (installRun.envLines). A restore takes
// none of them from a `secrets` object, which holds the lines of the machine it was made on. The list is here, for the restore to read,
// because a copy of it there fell behind when the install began to write CLAIM_HOST.
func InstallOwnedEnvKeys() []string {
	return []string{"CTRLZ_ENV_FILE", "CTRLZ_SECRETS_DIR", "CTRLZ_HUB_HOST", "CTRLZ_PANEL_HOST", "CLAIM_HOST", "CTRLZ_ADMIN_HOST",
		"CTRLZ_WORKER_DNS1", "CTRLZ_WORKER_DNS2", "CTRLZ_WORKER_DNS3"}
}

// ReplaceEnvLines returns text with each KEY=value line of want replaced where the key is already there and appended where it
// is not; every other line stays as it is. It reports whether anything changed. Only these lines are touched: compose.env also
// holds the hosts, the ports and the profile, which an operator wrote.
func ReplaceEnvLines(text string, want []string) (string, bool) {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		lines = nil
	}
	changed := false
	for _, w := range want {
		key, _, _ := strings.Cut(w, "=")
		found := false
		for i, l := range lines {
			if k, _, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == key {
				found = true
				if l != w {
					lines[i] = w
					changed = true
				}
			}
		}
		if !found {
			lines = append(lines, w)
			changed = true
		}
	}
	return strings.Join(lines, "\n") + "\n", changed
}

// ChronyAllowText is the allow file of chrony (p6-ops 9.5, P4 7.10): one `allow` per node address, so chrony's list and the table
// name one set. An empty set is a file with only its comment.
func ChronyAllowText(nodes []netip.Addr) string {
	ss := make([]string, 0, len(nodes))
	for _, a := range nodes {
		ss = append(ss, "allow "+a.String())
	}
	sort.Strings(ss)
	return "# Written by `ctrlz firewall apply` from the node file (p6-ops 9.5). Do not edit.\n" + strings.Join(append(ss, ""), "\n")
}
