package lint_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// scripts/install/server.sh (spec p6-ops 9.6, T-366). The tests run the real script, in every POSIX shell the host
// has (sh, and dash where it exists, the shell of Ubuntu), against a scratch tree (CTRLZ_SERVER_ROOT) with stand-ins for
// curl, dpkg, systemctl, snap and sleep. What they pin: a host that is not Ubuntu 24.04 amd64 is refused before an
// argument is read, a file made or a byte fetched; a node whose resolver names its own address or one of the fleet is
// refused in every spelling of the address and before the fetch; the node.sh that runs is the one whose hash was given,
// and it gets the token on standard input and nowhere else; the host's downloads are turned off after a good install and
// only then; and the panel's ctrlz-host that runs is a checked copy.

const (
	ssNodeIP1 = "192.0.2.1"
	ssNodeIP2 = "192.0.2.2"
	ssToken   = "test-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

const (
	// ssPin is the standard base64 of 32 bytes of 0x11, the shape curl's --pinnedpubkey takes.
	ssPin     = "sha256//" + "ERERERERERERERERERERERERERERERERERERERERERE="
	ssRootSHA = "abababababababababababababababababababababababababababababababab"
)

// ssUnits are the units of 9.6's list that the scratch tree holds (a host without one of them is skipped by the script).
func ssUnits() []string {
	return []string{
		"apt-daily.timer", "apt-daily.service", "apt-daily-upgrade.timer", "apt-daily-upgrade.service", "motd-news.timer",
		"motd-news.service", "esm-cache.service", "apt-news.service", "update-notifier-motd.timer", "update-notifier-motd.service", "fwupd-refresh.timer", "fwupd-refresh.service",
		"update-notifier-download.timer", "update-notifier-download.service",
	}
}

type ssBox struct {
	t     *testing.T
	sh    string
	shDir string
	root  string
	stub  string
	bin   string
	// dir is the working directory of the script; empty means the test process's own.
	dir string
}

// ssShells are the shells the tests run the script in.
func ssShells(t *testing.T) []string {
	t.Helper()
	var out []string
	if sh, err := exec.LookPath("sh"); err == nil {
		out = append(out, sh)
	} else if git := `C:\Program Files\Git\usr\bin\sh.exe`; fileExists(git) {
		out = append(out, git)
	}
	if dash, err := exec.LookPath("dash"); err == nil {
		out = append(out, dash)
	}
	if len(out) == 0 {
		t.Skip("no sh on PATH")
	}
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func newSSBox(t *testing.T, sh string) *ssBox {
	t.Helper()
	b := &ssBox{t: t, sh: sh, root: t.TempDir(), stub: t.TempDir(), bin: t.TempDir()}
	if strings.HasSuffix(strings.ToLower(sh), `\git\usr\bin\sh.exe`) {
		b.shDir = filepath.Dir(sh)
	}
	for _, d := range []string{"etc", "var/tmp", "lib/systemd/system", "run/systemd/resolve"} {
		if err := os.MkdirAll(filepath.Join(b.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range ssUnits() {
		b.put("lib/systemd/system/"+u, "[Unit]\n")
	}
	b.put("etc/os-release", "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n")
	b.put("run/systemd/resolve/resolv.conf", "nameserver 192.0.2.53\n")
	b.put("etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0\n")
	slash := filepath.ToSlash(b.stub)
	calls := `echo "$(basename "$0") $*" >> '` + slash + `/calls.log'` + "\n"
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(b.bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// curl: copies the prepared node.sh to --output; what it is given on standard input is kept, to show it reads none.
	write("curl", calls+`cat >> '`+slash+`/curl.stdin'
out=
while [ $# -gt 0 ]; do
  [ "$1" = --output ] && out=$2
  shift
done
if [ -s '`+slash+`/curl_seq' ]; then
  rc=$(head -n 1 '`+slash+`/curl_seq')
  tail -n +2 '`+slash+`/curl_seq' > '`+slash+`/curl_seq.tmp'
  mv '`+slash+`/curl_seq.tmp' '`+slash+`/curl_seq'
else
  rc=$(cat '`+slash+`/curl_rc')
fi
[ "$rc" = 0 ] || exit "$rc"
cp '`+slash+`/node.sh.body' "$out"
`)
	write("dpkg", `cat '`+slash+`/arch'`+"\n")
	write("sleep", "exit 0\n")
	unit := `for u in $(cat '` + slash + `/fail_units' 2>/dev/null); do
  case " $* " in *" $u "*) exit 1 ;; esac
done
`
	// snapd is enabled and runs, unless a test says otherwise.
	snapd := `case "${1:-}" in
is-enabled) w=$(cat '` + slash + `/snapd_word' 2>/dev/null) || w=enabled; echo "$w"; [ "$w" = enabled ]; exit ;;
is-active) [ ! -e '` + slash + `/snapd_stopped' ]; exit ;;
esac
`
	write("systemctl", calls+snapd+unit)
	write("snap", calls+`[ ! -e '`+slash+`/snap_fails' ] || exit 1`+"\n")
	b.setStub("arch", "amd64\n")
	b.setStub("curl_rc", "0\n")
	b.setStub("node_rc", "0\n")
	b.nodeScript(`#!/bin/sh
cat > '` + slash + `/node.stdin'
printf '%s\n' "$@" > '` + slash + `/node.args'
exit "$(cat '` + slash + `/node_rc')"
`)
	return b
}

// nodeScript sets the node.sh the stand-in curl serves and returns its SHA-256.
func (b *ssBox) nodeScript(body string) string {
	b.setStub("node.sh.body", body)
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func (b *ssBox) setStub(name, body string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.stub, name), []byte(body), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

func (b *ssBox) put(rel, body string) {
	b.t.Helper()
	p := filepath.Join(b.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b *ssBox) stubFile(name string) string {
	data, _ := os.ReadFile(filepath.Join(b.stub, name))
	return string(data)
}

func (b *ssBox) calls() string { return b.stubFile("calls.log") }

func (b *ssBox) run(stdin string, args ...string) (string, int) {
	b.t.Helper()
	script := filepath.ToSlash(filepath.Join(repoRoot(b.t), "scripts", "install", "server.sh"))
	// The program is the host shell, found with LookPath: dockerexec_test.go lists this file in execFromVariable.
	sh := b.sh
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	cmd.Dir = b.dir
	path := filepath.ToSlash(b.bin) + string(os.PathListSeparator) + os.Getenv("PATH")
	if b.shDir != "" {
		path += string(os.PathListSeparator) + b.shDir
	}
	cmd.Env = append(os.Environ(), "CTRLZ_SERVER_ROOT="+filepath.ToSlash(b.root), "PATH="+path)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	rc := 0
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if err != nil {
		b.t.Fatal(err)
	}
	return out.String(), rc
}

// files lists every file of the scratch root.
func (b *ssBox) files() []string {
	var out []string
	_ = filepath.WalkDir(b.root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(b.root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func ssNodeArgs(sha string, extra ...string) []string {
	args := []string{"node", "--script-sha256", sha}
	args = append(args, extra...)
	return append(args, "--hub", "203.0.113.5", "--pin", ssPin, "--token-stdin", "--root", ssRootSHA,
		"--dns-bind-ip", ssNodeIP1, "--dns-advertised-ip", ssNodeIP1, "--proxy-bind-ip", ssNodeIP2, "--proxy-advertised-ip", ssNodeIP2)
}

// forShells runs fn once per shell, each with a fresh box.
func forShells(t *testing.T, fn func(t *testing.T, b *ssBox)) {
	for _, sh := range ssShells(t) {
		t.Run(filepath.Base(strings.ReplaceAll(sh, `\`, "/")), func(t *testing.T) {
			fn(t, newSSBox(t, sh))
		})
	}
}

func TestServerScriptRefusesAnyHostButUbuntu2404Amd64BeforeAnything(t *testing.T) {
	cases := []struct{ name, osrelease, arch string }{
		{"ubuntu 22.04", "ID=ubuntu\nVERSION_ID=\"22.04\"\n", "amd64"},
		{"ubuntu 26.04", "ID=ubuntu\nVERSION_ID=\"26.04\"\n", "amd64"},
		{"debian 12", "ID=debian\nVERSION_ID=\"12\"\n", "amd64"},
		{"no os-release", "", "amd64"},
		{"ubuntu 24.04 on arm64", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", "arm64"},
	}
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\nexit 0\n")
		for _, c := range cases {
			for _, mode := range [][]string{ssNodeArgs(sha), {"panel", "install", "--root-hash", ssRootSHA}, {"node", "--bad-option", "x"}, {"nonsense"}} {
				if c.osrelease == "" {
					_ = os.Remove(filepath.Join(b.root, "etc", "os-release"))
				} else {
					b.put("etc/os-release", c.osrelease)
				}
				b.setStub("arch", c.arch+"\n")
				before := b.files()
				out, rc := b.run(ssToken+"\n", mode...)
				if rc != 1 || !strings.Contains(out, "not Ubuntu 24.04") && !strings.Contains(out, "not amd64") {
					t.Errorf("%s %v: exit %d\n%s", c.name, mode[:1], rc, out)
				}
				if got := b.calls(); got != "" {
					t.Errorf("%s: a command ran on a refused host:\n%s", c.name, got)
				}
				if after := b.files(); strings.Join(after, "\n") != strings.Join(before, "\n") {
					t.Errorf("%s: files changed on a refused host: %v", c.name, after)
				}
				if strings.Contains(out, ssToken) {
					t.Errorf("the token is in the output")
				}
			}
		}
	})
}

func TestServerScriptNodeFetchesChecksAndRunsNodeSh(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript(`#!/bin/sh
cat > '` + filepath.ToSlash(b.stub) + `/node.stdin'
printf '%s\n' "$@" > '` + filepath.ToSlash(b.stub) + `/node.args'
echo "ran as $0" > '` + filepath.ToSlash(b.stub) + `/node.ran'
`)
		args := ssNodeArgs(sha, "--fleet-dns-ips", "198.51.100.7,2001:db8::7")
		out, rc := b.run(ssToken+"\n", append(args, "--free-bind-ip", "192.0.2.3", "--free-advertised-ip", "192.0.2.3")...)
		if rc != 0 {
			t.Fatalf("exit %d\n%s", rc, out)
		}
		calls := b.calls()
		if !strings.Contains(calls, "--pinnedpubkey "+ssPin) || !strings.Contains(calls, "https://203.0.113.5:9443/install/node.sh") ||
			!strings.Contains(calls, "--proto =https") || !strings.Contains(calls, "--tlsv1.3") {
			t.Errorf("the fetch is not under the pin over https to the hub:\n%s", calls)
		}
		if n := strings.Count(calls, "curl "); n != 1 {
			t.Errorf("curl ran %d times, want the one fetch of node.sh", n)
		}
		// The token reaches node.sh and only node.sh: not curl's standard input, not an argument, not a log line.
		if got := strings.TrimSpace(b.stubFile("node.stdin")); got != ssToken {
			t.Errorf("node.sh read %q from standard input", got)
		}
		if b.stubFile("curl.stdin") != "" {
			t.Errorf("curl read standard input")
		}
		if strings.Contains(calls, ssToken) || strings.Contains(out, ssToken) || strings.Contains(b.stubFile("node.args"), ssToken) {
			t.Errorf("the token is in an argument, a call log or the output")
		}
		// Every option goes on to node.sh in its order; the two that are this script's do not.
		want := []string{"--hub", "203.0.113.5", "--pin", ssPin, "--token-stdin", "--root", ssRootSHA,
			"--dns-bind-ip", ssNodeIP1, "--dns-advertised-ip", ssNodeIP1, "--proxy-bind-ip", ssNodeIP2, "--proxy-advertised-ip", ssNodeIP2,
			"--free-bind-ip", "192.0.2.3", "--free-advertised-ip", "192.0.2.3"}
		if got := strings.Fields(b.stubFile("node.args")); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("node.sh got\n%v\nwant\n%v", got, want)
		}
		if ran := b.stubFile("node.ran"); !strings.Contains(ran, filepath.ToSlash(b.root)) || !strings.Contains(ran, "/var/tmp/ctrlz-server.") {
			t.Errorf("node.sh did not run from the script's private directory: %q", ran)
		}
		if left, _ := filepath.Glob(filepath.Join(b.root, "var", "tmp", "ctrlz-server.*")); len(left) != 0 {
			t.Errorf("the working directory was left behind: %v", left)
		}
	})
}

func TestServerScriptNodeTurnsOffTheHostsDownloadsAfterAGoodInstall(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\n")
		// A host that lacks one of the units: it is skipped, not failed.
		_ = os.Remove(filepath.Join(b.root, "lib", "systemd", "system", "fwupd-refresh.timer"))
		out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...)
		if rc != 0 {
			t.Fatalf("exit %d\n%s", rc, out)
		}
		calls := b.calls()
		for _, u := range ssUnits() {
			masked := strings.Contains(calls, "systemctl mask --now "+u+"\n")
			if u == "fwupd-refresh.timer" {
				if masked {
					t.Errorf("a unit the host does not have was masked")
				}
				continue
			}
			if !masked {
				t.Errorf("%s was not turned off:\n%s", u, calls)
			}
		}
		if !strings.Contains(calls, "snap refresh --hold\n") {
			t.Errorf("snap refresh was not held:\n%s", calls)
		}
		// Only after the install: the fetch comes first.
		if strings.Index(calls, "curl ") > strings.Index(calls, "systemctl ") {
			t.Errorf("the downloads were turned off before node.sh was fetched")
		}
	})
}

func TestServerScriptNodeFailureOfNodeShTurnsNothingOffAndKeepsItsCode(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\nexit 7\n")
		out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...)
		if rc != 7 {
			t.Fatalf("exit %d, want node.sh's 7\n%s", rc, out)
		}
		if strings.Contains(b.calls(), "systemctl") || strings.Contains(b.calls(), "snap") {
			t.Errorf("the downloads were turned off after a failed install:\n%s", b.calls())
		}
	})
}

func TestServerScriptNodeReportsADownloadItCouldNotTurnOff(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\n")
		b.setStub("fail_units", "motd-news.timer\n")
		b.setStub("snap_fails", "1\n")
		out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...)
		if rc == 0 || !strings.Contains(out, "motd-news.timer") || !strings.Contains(out, "snap-refresh-hold") {
			t.Fatalf("exit %d, the failures are not named:\n%s", rc, out)
		}
		// The rest were still tried.
		if !strings.Contains(b.calls(), "systemctl mask --now update-notifier-download.service") {
			t.Errorf("one failure stopped the others:\n%s", b.calls())
		}
	})
}

// A masked snapd refreshes nothing and answers no client: the install of such a host is a good one. One that is only disabled comes back
// at the next boot, with nothing held.
func TestServerScriptNodePassesAHostWhoseSnapDaemonIsMasked(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\n")
		b.setStub("snap_fails", "1\n")
		b.setStub("snapd_stopped", "1\n")
		b.setStub("snapd_word", "masked\n")
		if out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...); rc != 0 {
			t.Fatalf("masked: exit %d\n%s", rc, out)
		}
		b.setStub("snapd_word", "disabled\n")
		if out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...); rc == 0 || !strings.Contains(out, "snap-refresh-hold") {
			t.Fatalf("disabled: exit %d\n%s", rc, out)
		}
	})
}

func TestServerScriptNodeRunsNothingWhoseHashIsNotTheGivenOne(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		b.nodeScript("#!/bin/sh\ntouch '" + filepath.ToSlash(b.stub) + "/evil.ran'\n")
		out, rc := b.run(ssToken+"\n", ssNodeArgs(strings.Repeat("0", 64))...)
		if rc != 1 || !strings.Contains(out, "does not match --script-sha256") {
			t.Fatalf("exit %d\n%s", rc, out)
		}
		if fileExists(filepath.Join(b.stub, "evil.ran")) || strings.Contains(b.calls(), "systemctl") {
			t.Errorf("a script that failed its hash ran, or the host was changed")
		}
		// A failed fetch (a pin mismatch is curl's 90) is not tried again and runs nothing.
		b.setStub("curl_rc", "90\n")
		out, rc = b.run(ssToken+"\n", ssNodeArgs(strings.Repeat("0", 64))...)
		if rc != 1 || !strings.Contains(out, "curl exit 90") || strings.Count(b.calls(), "curl ") != 2 {
			t.Errorf("exit %d, a pin mismatch was retried or not reported:\n%s\n%s", rc, out, b.calls())
		}
	})
}

func TestServerScriptNodeRefusesWhatNodeShRefusesBeforeFetching(t *testing.T) {
	good := ssNodeArgs(strings.Repeat("0", 64))
	without := func(opt string) []string {
		var out []string
		for i := 0; i < len(good); i++ {
			if good[i] == opt {
				i++
				continue
			}
			out = append(out, good[i])
		}
		return out
	}
	swap := func(opt, val string) []string {
		out := append([]string(nil), good...)
		for i := range out {
			if out[i] == opt {
				out[i+1] = val
			}
		}
		return out
	}
	cases := map[string][]string{
		"no script hash":        without("--script-sha256"),
		"short script hash":     swap("--script-sha256", "abcd"),
		"upper-case hash":       swap("--script-sha256", strings.Repeat("A", 64)),
		"no pin":                without("--pin"),
		"bad pin":               swap("--pin", "sha256//a b"),
		"pin without prefix":    swap("--pin", "AAAA"),
		"bad hub":               swap("--hub", "evil;host"),
		"no token-stdin":        without("--token-stdin"),
		"not an address":        swap("--dns-bind-ip", "not-an-ip"),
		"unknown option":        append(append([]string(nil), good...), "--token", "x"),
		"half a free pair":      append(append([]string(nil), good...), "--free-bind-ip", "192.0.2.3"),
		"a value with no value": append(append([]string(nil), good...), "--free-outgoing-ip"),
		"bad fleet list":        append(append([]string(nil), good...), "--fleet-dns-ips", "1.2.3.4,,5.6.7.8"),
		"fleet not an address":  append(append([]string(nil), good...), "--fleet-dns-ips", "1.2.3"),
	}
	forShells(t, func(t *testing.T, b *ssBox) {
		for name, args := range cases {
			out, rc := b.run(ssToken+"\n", args...)
			if rc == 0 {
				t.Errorf("%s: accepted\n%s", name, out)
			}
			if b.calls() != "" {
				t.Errorf("%s: a command ran before the refusal:\n%s", name, b.calls())
			}
			if strings.Contains(out, ssToken) {
				t.Errorf("%s: the token is in the output", name)
			}
		}
	})
}

// The resolver refusal. Each row is an address as a resolver file may spell it; every one is the same value as the
// address it names, so a spelling is no way around the check (T-561).
func TestServerScriptNodeRefusesAHostResolverThatNamesANodeInAnySpelling(t *testing.T) {
	const v6 = "2001:db8:0:0:0:0:0:1"
	cases := []struct {
		name, line string
		extra      []string // options that make the address the node's or the fleet's
		file       string
		want       string // text of the refusal, empty when the host is fine
	}{
		{"dns bind", "nameserver 192.0.2.1", nil, "etc/resolv.conf", "an address of this node"},
		{"proxy address in the resolved file", "nameserver 192.0.2.2", nil, "run/systemd/resolve/resolv.conf", "an address of this node"},
		{"tab and trailing text", "nameserver\t192.0.2.1\t# ours", nil, "etc/resolv.conf", "an address of this node"},
		{"free address", "nameserver 192.0.2.3", []string{"--free-bind-ip", "192.0.2.3", "--free-advertised-ip", "192.0.2.3"}, "etc/resolv.conf", "an address of this node"},
		{"fleet address", "nameserver 198.51.100.7", []string{"--fleet-dns-ips", "198.51.100.7,203.0.113.9"}, "etc/resolv.conf", "node of the fleet"},
		{"fleet, second entry", "nameserver 203.0.113.9", []string{"--fleet-dns-ips", "198.51.100.7,203.0.113.9"}, "run/systemd/resolve/resolv.conf", "node of the fleet"},
		{"fleet ipv6 upper case", "nameserver 2001:DB8::1", []string{"--fleet-dns-ips", v6}, "etc/resolv.conf", "node of the fleet"},
		{"fleet ipv6 compressed", "nameserver 2001:db8::1", []string{"--fleet-dns-ips", "2001:0DB8:0000::0001"}, "etc/resolv.conf", "node of the fleet"},
		{"fleet ipv6 with a zone", "nameserver 2001:db8::1%eth0", []string{"--fleet-dns-ips", v6}, "etc/resolv.conf", "node of the fleet"},
		{"fleet ipv6 in brackets", "nameserver [2001:db8::1]", []string{"--fleet-dns-ips", v6}, "etc/resolv.conf", "node of the fleet"},
		{"ipv4-mapped ipv6 of an ipv4 node", "nameserver ::ffff:198.51.100.7", []string{"--fleet-dns-ips", "198.51.100.7"}, "etc/resolv.conf", "node of the fleet"},
		{"ipv4-mapped in hex groups", "nameserver ::FFFF:c633:6407", []string{"--fleet-dns-ips", "198.51.100.7"}, "etc/resolv.conf", "node of the fleet"},
		{"ipv4 spelled as an ipv6 fleet entry", "nameserver 198.51.100.7", []string{"--fleet-dns-ips", "::ffff:198.51.100.7"}, "etc/resolv.conf", "node of the fleet"},
		{"a leading zero is not read", "nameserver 192.000.2.1", nil, "etc/resolv.conf", "can compare"},
		{"garbage is not read", "nameserver not-an-address", nil, "etc/resolv.conf", "can compare"},
		// Hosts that are fine.
		{"the resolved stub", "nameserver 127.0.0.53", nil, "etc/resolv.conf", ""},
		{"a neighbour address", "nameserver 192.0.2.10", nil, "etc/resolv.conf", ""},
		{"a public resolver", "nameserver 9.9.9.9", []string{"--fleet-dns-ips", "198.51.100.7"}, "etc/resolv.conf", ""},
		{"a nameserver in a comment", "# nameserver 192.0.2.1", nil, "etc/resolv.conf", ""},
		{"the word only in options", "options nameserver 192.0.2.1", nil, "etc/resolv.conf", ""},
		{"another ipv6", "nameserver 2001:db8::2", []string{"--fleet-dns-ips", v6}, "etc/resolv.conf", ""},
		{"a star is a character", "nameserver *", []string{}, "etc/resolv.conf", "can compare"},
	}
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\n")
		for _, c := range cases {
			_ = os.Remove(filepath.Join(b.stub, "calls.log"))
			b.put("etc/resolv.conf", "nameserver 127.0.0.53\n")
			b.put("run/systemd/resolve/resolv.conf", "nameserver 192.0.2.53\n")
			b.put(c.file, "# generated\n"+c.line+"\n")
			out, rc := b.run(ssToken+"\n", ssNodeArgs(sha, c.extra...)...)
			if c.want == "" {
				if rc != 0 {
					t.Errorf("%s: refused a fine host (exit %d)\n%s", c.name, rc, out)
				}
				continue
			}
			if rc != 1 || !strings.Contains(out, c.want) {
				t.Errorf("%s: exit %d, want a refusal with %q\n%s", c.name, rc, c.want, out)
			}
			if got := b.calls(); got != "" {
				t.Errorf("%s: the host was touched or fetched from after the refusal:\n%s", c.name, got)
			}
			if left, _ := filepath.Glob(filepath.Join(b.root, "var", "tmp", "ctrlz-server.*")); len(left) != 0 {
				t.Errorf("%s: a working directory was made before the refusal", c.name)
			}
		}
	})
}

func TestServerScriptNodeLooksAtBothResolverFilesAndMissingOnesAreFine(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\n")
		_ = os.Remove(filepath.Join(b.root, "etc", "resolv.conf"))
		_ = os.Remove(filepath.Join(b.root, "run", "systemd", "resolve", "resolv.conf"))
		if out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...); rc != 0 {
			t.Fatalf("a host with no resolver file was refused: exit %d\n%s", rc, out)
		}
		// The name is on the second line of a file that also holds a good one, with a CR before the line end.
		b.put("run/systemd/resolve/resolv.conf", "nameserver 9.9.9.9\r\nnameserver 192.0.2.1\r\n")
		if out, rc := b.run(ssToken+"\n", ssNodeArgs(sha)...); rc != 1 || !strings.Contains(out, "an address of this node") {
			t.Fatalf("exit %d\n%s", rc, out)
		}
	})
}

// ---- panel ----------------------------------------------------------------------------------------------------------

func ssHostBinary(t *testing.T, b *ssBox) (path, sum string) {
	t.Helper()
	dir := t.TempDir()
	body := "#!/bin/sh\necho \"ctrlz-host $* from $0\" > '" + filepath.ToSlash(b.stub) + "/host.ran'\nexit \"$(cat '" + filepath.ToSlash(b.stub) + "/host_rc' 2>/dev/null || echo 0)\"\n"
	path = filepath.Join(dir, "ctrlz-host")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(body))
	return path, hex.EncodeToString(s[:])
}

func TestServerScriptPanelRunsACheckedCopyOfCtrlzHost(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		bin, sum := ssHostBinary(t, b)
		b.setStub("host_rc", "4\n")
		out, rc := b.run("", "panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", sum, "install", "--root-hash", ssRootSHA, "--hub-host", "203.0.113.5", "panel-1.ctrlz")
		if rc != 4 {
			t.Fatalf("exit %d, want the host tool's 4\n%s", rc, out)
		}
		ran := b.stubFile("host.ran")
		if !strings.HasPrefix(ran, "ctrlz-host install --root-hash "+ssRootSHA+" --hub-host 203.0.113.5 panel-1.ctrlz from ") {
			t.Errorf("the host tool got other arguments: %q", ran)
		}
		// It is the copy in the private directory that ran, not the file the caller named.
		if strings.Contains(ran, filepath.ToSlash(bin)) || !strings.Contains(ran, "/var/tmp/ctrlz-server.") {
			t.Errorf("the original ran: %q", ran)
		}
		if left, _ := filepath.Glob(filepath.Join(b.root, "var", "tmp", "ctrlz-server.*")); len(left) != 0 {
			t.Errorf("the copy was left behind: %v", left)
		}
		// The hash can come from the file the builder wrote beside the binary.
		if err := os.WriteFile(bin+".sha256", []byte(sum+"  ctrlz-host\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, rc := b.run("", "panel", "--host-bin", filepath.ToSlash(bin), "keys", "--out", "/tmp/x"); rc != 4 {
			t.Fatalf("with the .sha256 file: exit %d\n%s", rc, out)
		}
	})
}

func TestServerScriptPanelRunsNothingThatFailsItsHash(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		bin, sum := ssHostBinary(t, b)
		bad := strings.Repeat("0", 64)
		cases := map[string][]string{
			"a wrong hash":              {"panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", bad, "install"},
			"no hash anywhere":          {"panel", "--host-bin", filepath.ToSlash(bin), "install"},
			"a short hash":              {"panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", sum[:40], "install"},
			"an upper-case hash":        {"panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", strings.ToUpper(sum), "install"},
			"no binary":                 {"panel", "--host-bin", filepath.ToSlash(bin) + "-missing", "--host-sha256", sum, "install"},
			"a command it does not run": {"panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", sum, "doctor"},
			"no command":                {"panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", sum},
		}
		for name, args := range cases {
			out, rc := b.run("", args...)
			if rc == 0 {
				t.Errorf("%s: accepted\n%s", name, out)
			}
			if fileExists(filepath.Join(b.stub, "host.ran")) {
				t.Fatalf("%s: ctrlz-host ran", name)
			}
		}
		// The file the builder wrote holds a hash of another binary.
		if err := os.WriteFile(bin+".sha256", []byte(bad+"  ctrlz-host\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, rc := b.run("", "panel", "--host-bin", filepath.ToSlash(bin), "install"); rc != 1 || !strings.Contains(out, "does not match its SHA-256") || fileExists(filepath.Join(b.stub, "host.ran")) {
			t.Errorf("a wrong hash file: exit %d\n%s", rc, out)
		}
	})
}

func TestServerScriptPanelRefusesALinkAsTheBinary(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		bin, sum := ssHostBinary(t, b)
		link := filepath.Join(t.TempDir(), "ctrlz-host")
		if err := os.Symlink(bin, link); err != nil {
			t.Skipf("no symbolic link here: %v", err)
		}
		out, rc := b.run("", "panel", "--host-bin", filepath.ToSlash(link), "--host-sha256", sum, "install")
		if rc == 0 || fileExists(filepath.Join(b.stub, "host.ran")) {
			t.Errorf("a link was run: exit %d\n%s", rc, out)
		}
	})
}

// ---- what the script is not allowed to be ----------------------------------------------------------------------------

func TestServerScriptSourceHoldsTheFixedLimits(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "install", "server.sh"))
	if err != nil {
		t.Fatal(err)
	}
	var code []string
	for _, l := range strings.Split(string(src), "\n") {
		if t := strings.TrimSpace(l); !strings.HasPrefix(t, "#") {
			code = append(code, l)
		}
	}
	text := strings.Join(code, "\n")
	// It installs no packet filter (9.6) and runs no container, package manager or other downloader.
	for _, w := range []string{"nft ", "nftables", "iptables", "ip6tables", "ufw", "firewall-cmd", "docker", "podman", "apt-get", "apt ", "dpkg -i", "wget", "ftp"} {
		if strings.Contains(text, w) {
			t.Errorf("server.sh uses %q", w)
		}
	}
	// The one address it dials is the hub of the command, under the key pin; no URL is written out.
	urls := regexp.MustCompile(`https?://[^"'\s]*`).FindAllString(text, -1)
	if len(urls) != 1 || urls[0] != "https://$HUB_ADDR/install/node.sh" {
		t.Errorf("the URLs of server.sh are %v, want only the hub's node.sh", urls)
	}
	if n := len(regexp.MustCompile(`(?m)^[ \t]*curl `).FindAllString(text, -1)); n != 1 {
		t.Errorf("server.sh runs curl %d times", n)
	}
	// TLS is checked by the pin and never by switching it off: the only skipped check is the chain, as in node.sh.
	for _, w := range []string{"--proto '=https'", "--tlsv1.3", "--pinnedpubkey"} {
		if !strings.Contains(text, w) {
			t.Errorf("the fetch lacks %s", w)
		}
	}
	if bashism := regexp.MustCompile(`(?m)^\s*(local|declare|typeset|source)\s|\[\[ |<<<|echo -e|\$\{!|pipefail`).FindString(text); bashism != "" {
		t.Errorf("a bashism: %q", bashism)
	}
	if regexp.MustCompile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]").Match(src) {
		t.Errorf("a raw control byte in server.sh")
	}
}

// ---- the fetch of node.sh: cut connections and the bound (9.6, O11-r1-1, O11-r1-2) --------------------------------------

func TestServerScriptNodeFetchRetriesACutConnectionUpToFourTimesAndNeverAPinMismatch(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		sha := b.nodeScript("#!/bin/sh\ncat >/dev/null\n")
		// Every exit code of the retry list is tried again, and a later good try succeeds and runs node.sh.
		for _, rc := range []string{"7", "18", "35", "52", "55", "56"} {
			_ = os.Remove(filepath.Join(b.stub, "calls.log"))
			b.setStub("curl_seq", rc+"\n"+rc+"\n")
			out, got := b.run(ssToken+"\n", ssNodeArgs(sha)...)
			if got != 0 || strings.Count(b.calls(), "curl ") != 3 {
				t.Fatalf("curl exit %s: exit %d, %d curl calls, want a good run on the third\n%s\n%s", rc, got, strings.Count(b.calls(), "curl "), out, b.calls())
			}
		}
		// Four repeats after the first try are allowed: the fifth try is the last one.
		_ = os.Remove(filepath.Join(b.stub, "calls.log"))
		b.setStub("curl_seq", "56\n56\n56\n56\n")
		if out, got := b.run(ssToken+"\n", ssNodeArgs(sha)...); got != 0 || strings.Count(b.calls(), "curl ") != 5 {
			t.Fatalf("four cut connections then a good one: exit %d, %d curl calls\n%s", got, strings.Count(b.calls(), "curl "), out)
		}
		// Five cut connections in a row: it gives up, naming the tries, and runs and turns off nothing.
		_ = os.Remove(filepath.Join(b.stub, "calls.log"))
		b.setStub("curl_seq", "56\n56\n56\n56\n56\n56\n")
		out, got := b.run(ssToken+"\n", ssNodeArgs(sha)...)
		if got != 1 || !strings.Contains(out, "curl exit 56 after 5 tries") || strings.Count(b.calls(), "curl ") != 5 || strings.Contains(b.calls(), "systemctl") {
			t.Fatalf("exit %d\n%s\n%s", got, out, b.calls())
		}
		// Any other failure is not tried again.
		_ = os.Remove(filepath.Join(b.stub, "calls.log"))
		b.setStub("curl_seq", "22\n")
		if out, got = b.run(ssToken+"\n", ssNodeArgs(sha)...); got != 1 || !strings.Contains(out, "curl exit 22") || strings.Count(b.calls(), "curl ") != 1 {
			t.Fatalf("exit %d\n%s\n%s", got, out, b.calls())
		}
	})
}

// ---- where ctrlz-host is looked for (O11-r1-3) ----------------------------------------------------------------------------

func TestServerScriptPanelNeverTakesCtrlzHostFromTheWorkingDirectory(t *testing.T) {
	forShells(t, func(t *testing.T, b *ssBox) {
		bin, sum := ssHostBinary(t, b)
		// The caller's directory holds a binary and the hash file beside it, as a planted pair would.
		if err := os.WriteFile(bin+".sha256", []byte(sum+"  ctrlz-host\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		b.dir = filepath.Dir(bin)
		out, rc := b.run("", "panel", "install", "--root-hash", ssRootSHA)
		if rc != 1 || !strings.Contains(out, "ctrlz-host binary is not there") || fileExists(filepath.Join(b.stub, "host.ran")) {
			t.Fatalf("exit %d, the binary of the working directory was used\n%s", rc, out)
		}
		// The message of a good run names the file that was checked and run.
		b.dir = ""
		out, rc = b.run("", "panel", "--host-bin", filepath.ToSlash(bin), "--host-sha256", sum, "install", "--root-hash", ssRootSHA)
		if rc != 0 || !strings.Contains(out, "("+filepath.ToSlash(bin)+") matches its SHA-256") {
			t.Fatalf("exit %d\n%s", rc, out)
		}
	})
}
