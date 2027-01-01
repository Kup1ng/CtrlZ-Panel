package vmlab

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hostFilterLab runs step_host_filter of steps.sh with a node1 that is a directory: `vms` runs the script it is handed in a
// bash where nft only writes what it was asked down and journalctl prints the journal given, and the agent's binary is a file
// with the words of one detector. The waits for the alert are not run; each answers as if the panel followed after 420 s.
const hostFilterLab = `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
printf '%s\n' "$FAKE_BINARY" >"$WORK/ctrlz-node"
printf '%s\n' "$FAKE_JOURNAL" >"$WORK/journal"
admin_relogin() { :; }
host_filter_alerts() { echo 0; }
wait_alerts() { echo "wait $1" >>"$WORK/calls"; echo 420; }
vms() {
  local r=$1 body; shift
  body=$(command cat)
  if [ "${1:-}" = /usr/local/bin/ctrlz-node ]; then set -- "$WORK/ctrlz-node"; fi
  {
    echo 'nft() { printf "nft %s\n" "$*" >>"$WORK/calls"; }'
    echo 'journalctl() { command cat "$WORK/journal"; }'
    printf '%s\n' "$body"
  } >"$WORK/remote.sh"
  bash "$WORK/remote.sh" "$@"
}
step_host_filter
`

const (
	foundLine = `node1 ctrlz-agent[7]: ctrlz-agent alert code=host_filter_found detail="a packet filter of the host reaches the node: table inet labforeign chain input at hook input: drop"`

	labAddTable = "nft add table inet labforeign\n" +
		"nft add chain inet labforeign input { type filter hook input priority 0; policy accept; }\n" +
		"nft add rule inet labforeign input ip daddr 10.77.0.111 ip saddr 192.0.2.1 udp dport 53 drop\n" +
		"wait 1\n"
)

// TestStepHostFilterOnBothDetectors: on a node whose detector is the new one the rules that must not count are loaded before
// the raising table goes and stay through the wait for the alert to end, and the rows are what the judge passes; on an older
// node, which would raise on some of them, they are never loaded and the judge passes too. Mutations caught: the raising rule
// going back to one the new detector leaves alone; the harmless rules removed with the raising one (the wait then proves
// nothing of them) or given to an old node (which then never clears); the journal read without asking for the chain; a
// detector that could not be read passing as an old node.
func TestStepHostFilterOnBothDetectors(t *testing.T) {
	harmless := "nft add table inet labharmless\n" +
		"nft add chain inet labharmless input { type filter hook input priority 0; policy accept; }\n" +
		"nft add rule inet labharmless input ip daddr 10.77.0.111 udp dport 5353 drop\n" +
		"nft add rule inet labharmless input tcp dport 22 ip saddr 192.0.2.1 drop\n" +
		"nft add rule inet labharmless input ct state invalid drop\n" +
		"nft add rule inet labharmless input icmp type echo-request drop\n"
	oldCalls := labAddTable + "nft delete table inet labforeign\nwait 0\n"
	for _, c := range []struct {
		name, binary, journal, calls, rows, problem string
	}{
		{"new", "x host_filter_unread host_filter_found x", foundLine,
			labAddTable + harmless + "nft delete table inet labforeign\nwait 0\nnft delete table inet labharmless\n",
			"before\t0\t0\nnode\tnew\t0\nrule\t1\t420\nfound\t1\t0\nremoved\t0\t420\nharmless\t0\t420\n", ""},
		{"new, and the journal names another chain", "host_filter_unread host_filter_found",
			strings.ReplaceAll(foundLine, "labforeign", "other"),
			labAddTable + harmless + "nft delete table inet labforeign\nwait 0\nnft delete table inet labharmless\n",
			"before\t0\t0\nnode\tnew\t0\nrule\t1\t420\nfound\t0\t0\nremoved\t0\t420\nharmless\t0\t420\n", "the journal line of the rule found"},
		{"old", "x host_filter_unread x", "", oldCalls,
			"before\t0\t0\nnode\told\t0\nrule\t1\t420\nfound\t-\t0\nremoved\t0\t420\nharmless\t-\t0\n", ""},
		{"a binary with neither code", "nothing of the kind", "", oldCalls,
			"before\t0\t0\nnode\tunknown\t0\nrule\t1\t420\nfound\t-\t0\nremoved\t0\t420\nharmless\t-\t0\n", "which detector the node has was not read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, work, out := runBash(t, hostFilterLab, "FAKE_BINARY="+c.binary, "FAKE_JOURNAL="+c.journal)
			calls, err := os.ReadFile(filepath.Join(work, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			if got := string(calls); got != c.calls {
				t.Errorf("the step did\n%s\nwant\n%s", got, c.calls)
			}
			tsv, err := os.ReadFile(filepath.Join(out, fileHostFilter))
			if err != nil {
				t.Fatal(err)
			}
			if got := string(tsv); got != c.rows {
				t.Errorf("hostfilter.tsv is %q, want %q", got, c.rows)
			}
			var rows [][]string
			for _, line := range strings.Split(strings.TrimSuffix(string(tsv), "\n"), "\n") {
				rows = append(rows, strings.Split(line, "\t"))
			}
			problems := strings.Join(judgeHostFilter(rows), "\n")
			if c.problem == "" && problems != "" || !strings.Contains(problems, c.problem) {
				t.Errorf("the judge says %q, want %q", problems, c.problem)
			}
		})
	}
}
