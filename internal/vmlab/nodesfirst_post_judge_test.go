package vmlab

// The rest of what the night's kit reads of a node after a change (b6-nodechk.sh, `post`), beside what
// nodesfirst_env_judge_test.go holds it to. A release that broke one of these would pass the lab, stop the night and use up its
// bundle number.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// judgeNFSame: after an upgrade and after a way back alike, the allow list, the packages and the node users are as before the
// upgrade, no state was damaged and nothing is in the spool's bad directory.
func judgeNFSame(p *problems, name, node string, env map[string][]string) {
	for _, c := range []struct{ kind, what string }{
		{"xallow", "xray.allow"}, {"pkg", "the packages"}, {"user", "the node users"},
	} {
		before, after := env["before "+c.kind], env["after "+c.kind]
		if len(before) == 0 || !slices.Equal(before, after) {
			gone, came := nfOnly(before, after)
			p.add(name, "%s of %s changed: gone %q, new %q", c.what, node, gone, came)
		}
	}
	// A row that says nothing would compare equal to itself.
	if v := env["after xallow"]; len(v) == 1 && v[0] == "-" {
		p.add(name, "xray.allow of %s could not be read", node)
	}
	for _, row := range env["after pkg"] {
		if len(strings.Fields(row)) != 2 {
			p.add(name, "the version of a package of %s could not be read: %q", node, row)
		}
	}
	for _, c := range []struct{ kind, what string }{
		{"corrupt", "state.bin.corrupt files"}, {"spoolbad", "files in spool/bad"},
	} {
		if v := env["after "+c.kind]; len(v) != 1 || v[0] != "0" {
			p.add(name, "%s has %q %s after the change, want 0", node, v, c.what)
		}
	}
}

// judgeNFUpgraded is what only an upgraded node owes: the way back that the new release leaves (its directory, and the kept
// copies of the old and the new bundle, both accepted by ctrlz-verify), no upgrade asked for or under way, the Xray state
// files as they were, and the memory ceiling of ctrlz-dns with its environment. After a way back apply.sh leaves GOMEMLIMIT in
// place by design, so none of this is asked then.
func judgeNFUpgraded(p *problems, name, node string, env map[string][]string, kept []string) {
	for _, c := range []struct{ kind, want, what string }{
		{"upgradedir", "710 root:ctrlz", "/var/lib/ctrlz-upgrade"},
		{"keepdir", "700 root:root", "the directory of the kept copies"},
		{"pending", "no no", "an upgrade request and an upgrade in flight"},
		{"restore", "0", "the restore keys of the Xray state.json"},
	} {
		if v := env["after "+c.kind]; len(v) != 1 || v[0] != c.want {
			p.add(name, "%s of %s reads %q after the upgrade, want %q", c.what, node, v, c.want)
		}
	}
	var want []string
	for _, v := range kept {
		want = append(want, v+" ok")
	}
	got := env["after kept"]
	if gone, came := nfOnly(want, got); len(gone)+len(came) != 0 || len(got) != len(want) {
		p.add(name, "the kept copies of %s after the upgrade are %q, want %q", node, got, want)
	}
	before, after := env["before xfile"], env["after xfile"]
	if len(after) != 2 || !slices.Equal(before, after) {
		p.add(name, "the Xray state files of %s are %q after the upgrade and were %q", node, after, before)
	}
	judgeNFDNSMemory(p, name, node, env)
}

// judgeNFDNSMemory: ctrlz-dns of the new release has a MemoryMax of 75 % of the memory, within 1 % of it, and runs with
// GOTRACEBACK=none and a GOMEMLIMIT of 60 %, the figures apply.sh and the unit give it.
func judgeNFDNSMemory(p *problems, name, node string, env map[string][]string) {
	var kb int64
	if v := env["after memkb"]; len(v) == 1 {
		kb, _ = strconv.ParseInt(v[0], 10, 64)
	}
	if kb <= 0 {
		p.add(name, "the memory of the machine %s was not read", node)
		return
	}
	var max int64
	if v := nfByFirst(env["after unit"])["ctrlz-dns"]; len(v) == 2 {
		max, _ = strconv.ParseInt(v[0], 10, 64)
	}
	want := kb * 1024 / 4 * 3
	if off := max - want; off > want/100 || off < -want/100 {
		p.add(name, "MemoryMax of ctrlz-dns of %s is %d after the upgrade, want about %d (75 %% of the memory)", node, max, want)
	}
	var vars []string
	if v := env["after dnsenv"]; len(v) == 1 {
		vars = strings.Fields(v[0])
	}
	for _, v := range []string{"GOTRACEBACK=none", fmt.Sprintf("GOMEMLIMIT=%dMiB", kb*60/100/1024)} {
		if !slices.Contains(vars, v) {
			p.add(name, "ctrlz-dns of %s runs without %s after the upgrade: %q", node, v, vars)
		}
	}
}
