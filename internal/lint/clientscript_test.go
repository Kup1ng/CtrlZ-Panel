package lint_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/setup"
)

// scripts/client/ctrlz-linux.sh (spec p6-ops 9.9, T-367). The tests run the real script against a scratch tree
// (CTRLZ_LINUX_ROOT) with stand-ins for systemctl, resolvectl and the CA store tool, and the real openssl for the
// private-CA checks. What they pin: a setup code from a stranger is refused before a file is written; what is written
// is exactly what uninstall (and a failed verification) removes; the DoH path token is in no argument, no output and
// only in the root-only configuration; and no mode or option weakens TLS (S10).

const (
	clHost     = "abcdefghijklmnopqrstuvwxyz.dns.example.ir"
	clZone     = "dns.example.ir"
	clPrev     = "dns.old-example.ir"
	clPrimary  = "192.0.2.1"
	clFallback = "192.0.2.2"
	clToken    = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
)

type clBox struct {
	t    *testing.T
	sh   string
	root string
	stub string
	bin  string
	// hidePath, when set, replaces the inherited PATH: the same directories with some commands left out (see hide).
	hidePath string
	// shDir is the directory of the Git sh found by the fallback; the script no longer adds its own standard directories
	// under CTRLZ_LINUX_ROOT, so a Windows run needs the tools next to that sh on the PATH.
	shDir string
	// noRoot leaves CTRLZ_LINUX_ROOT empty, the way a machine has it. Only for commands that read and never write.
	noRoot bool
}

// newClBox builds the scratch tree: a resolv.conf that is the resolved stub, the stand-in commands and their knobs.
func newClBox(t *testing.T) *clBox {
	t.Helper()
	fallbackDir := ""
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
		fallbackDir = filepath.Dir(git)
	}
	b := &clBox{t: t, sh: sh, shDir: fallbackDir, root: t.TempDir(), stub: t.TempDir(), bin: t.TempDir()}
	for _, d := range []string{"etc", "run/systemd/resolve"} {
		if err := os.MkdirAll(filepath.Join(b.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(b.root, "etc", "resolv.conf")); err != nil {
		t.Skipf("no symbolic link here: %v", err)
	}
	// What resolved writes there while its stub listener runs.
	if err := os.WriteFile(filepath.Join(b.root, "run", "systemd", "resolve", "stub-resolv.conf"),
		[]byte("nameserver 127.0.0.53\noptions edns0 trust-ad\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	slash := filepath.ToSlash(b.stub)
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(b.bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	calls := `echo "` + `$(basename "$0") $*" >> '` + slash + `/calls.log'` + "\n"
	write("systemctl", calls+`case "$1" in
  --version) echo "systemd $(cat '`+slash+`/version')" ;;
  restart)
    # restart_fail holds how many restarts of resolved are still refused, the way a unit past its start limit refuses them.
    f='`+slash+`/restart_fail'
    if [ "$2" = systemd-resolved ] && [ -s "$f" ] && [ "$(cat "$f")" -gt 0 ]; then
      echo $(($(cat "$f") - 1)) > "$f"
      echo "Job for systemd-resolved.service failed: start request repeated too quickly." >&2
      exit 1
    fi
    # restart_pass lets that many restarts of resolved through and refuses every one after them.
    g='`+slash+`/restart_pass'
    if [ "$2" = systemd-resolved ] && [ -e "$g" ]; then
      [ "$(cat "$g")" -gt 0 ] || { echo "Job for systemd-resolved.service failed." >&2; exit 1; }
      echo $(($(cat "$g") - 1)) > "$g"
    fi ;;
  # A unit of ours stops being active once it is stopped. enable_fail and stop_fail make systemd refuse; with stop_fail the
  # unit keeps running and neither it nor its disable goes through.
  enable)
    [ ! -e '`+slash+`/enable_fail' ] || exit 1
    rm -f '`+slash+`/stopped-'"$3" ;;
  stop)
    [ ! -e '`+slash+`/stop_fail' ] || exit 1
    : > '`+slash+`/stopped-'"$2" ;;
  disable) [ ! -e '`+slash+`/stop_fail' ] || exit 1 ;;
  is-enabled) cat '`+slash+`/resolved_enabled' ;;
  is-active)
    case " $* " in
      *" NetworkManager "*) exit "$(cat '`+slash+`/nm_rc')" ;;
      *" systemd-resolved "*) exit "$(cat '`+slash+`/resolved_rc')" ;;
      *" ctrlz-doh.service "* | *" ctrlz-doh-fallback.service "*)
        for unit; do :; done
        [ ! -e '`+slash+`/stopped-'"$unit" ] || exit 3
        exit "$(cat '`+slash+`/unit_rc')" ;;
    esac ;;
esac
exit 0
`)
	write("resolvectl", calls+`case "$1" in
  status) cat '`+slash+`/status.txt' ;;
  dns) cat '`+slash+`/dns.txt' 2>/dev/null || true ;;
  domain) cat '`+slash+`/domain.txt' 2>/dev/null || true ;;
  query) cat '`+slash+`/query.txt' 2>/dev/null || exit 1 ;;
esac
`)
	write("nmcli", calls+`cat '`+slash+`/nmcli.txt' 2>/dev/null || true
`)
	// The lookup programs make. Unless a test says otherwise (getent.txt), it finds what resolvectl query finds.
	write("getent", calls+`if [ -e '`+slash+`/getent.txt' ]; then cat '`+slash+`/getent.txt'; else awk '{ print $2 "  STREAM x" }' '`+slash+`/query.txt'; fi
`)
	write("sleep", "exit 0\n")
	write("update-ca-certificates", calls+"exit 0\n")
	b.set("version", "255\n")
	b.set("resolved_enabled", "enabled\n")
	b.set("resolved_rc", "0\n")
	b.set("unit_rc", "0\n")
	b.set("nm_rc", "3\n") // no NetworkManager, unless a test says so
	b.okDoT()
	return b
}

func (b *clBox) set(name, body string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.stub, name), []byte(body), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// The servers of the two modes as resolvectl prints them.
const (
	clDoTServers = clPrimary + "#" + clHost + " " + clFallback + "#" + clHost
	clDoHServers = "127.0.53.53 127.0.53.54"
	// clStrict is the Global section of a resolved that uses strict DNS over TLS.
	clStrict = "Global\n       Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported\n"
)

// global makes the stand-in resolvectl list the servers as the global ones, with our "~." as the global domain.
func (b *clBox) global(servers string) {
	b.set("dns.txt", "Global: "+servers+"\n")
	b.set("domain.txt", "Global: ~.\n")
}

// okDoT makes the stand-in resolvectl answer as a resolved that took our drop-in.
func (b *clBox) okDoT() {
	b.set("status.txt", clStrict+"     DNS Servers: "+clDoTServers+"\n")
	b.global(clDoTServers)
	b.set("query.txt", "x.verify."+clZone+": "+clFallback+"                  -- link: eth0\n")
}

func (b *clBox) okDoH() {
	b.set("status.txt", "Global\n       Protocols: -LLMNR -mDNS DNSSEC=no/unsupported\n     DNS Servers: "+clDoHServers+"\n")
	b.global(clDoHServers)
	b.set("query.txt", "x.verify."+clZone+": "+clPrimary+"                  -- link: eth0\n")
}

// dohProxy puts a stand-in dnscrypt-proxy on the PATH.
func (b *clBox) dohProxy() {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.bin, "dnscrypt-proxy"), []byte("#!/bin/sh\necho 2.1.5\n"), 0o755); err != nil {
		b.t.Fatal(err)
	}
}

func (b *clBox) path(rel string) string { return filepath.Join(b.root, filepath.FromSlash(rel)) }

// run runs the script with the code on its standard input; the output is standard output and error together.
func (b *clBox) run(code string, args ...string) (string, int) {
	b.t.Helper()
	script := filepath.ToSlash(filepath.Join(repoRoot(b.t), "scripts", "client", "ctrlz-linux.sh"))
	// The program is the host shell, found with LookPath: dockerexec_test.go lists this file in execFromVariable.
	sh := b.sh
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	root := filepath.ToSlash(b.root)
	if b.noRoot {
		root = ""
	}
	cmd.Env = append(os.Environ(),
		"CTRLZ_LINUX_ROOT="+root,
		"PATH="+filepath.ToSlash(b.bin)+string(os.PathListSeparator)+b.inheritedPath()+b.shDirSuffix())
	cmd.Stdin = strings.NewReader(code + "\n")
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

// files lists every file and link of the root, so a leftover of an install shows.
func (b *clBox) files() []string {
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

func (b *clBox) calls() string {
	data, _ := os.ReadFile(filepath.Join(b.stub, "calls.log"))
	return string(data)
}

func (b *clBox) read(rel string) string {
	b.t.Helper()
	data, err := os.ReadFile(b.path(rel))
	if err != nil {
		b.t.Fatal(err)
	}
	return string(data)
}

// clCode is a setup code of the given JSON text.
func clCode(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }

func clJSON(extra string) string {
	return `{"v":1,"host":"` + clHost + `","primary":"` + clPrimary + `","fallback":"` + clFallback + `"` + extra + `}`
}

func clDoHJSON() string { return clJSON(`,"doh_path":"/` + clToken + `"`) }

func TestClientScriptDoTInstallsOneDropInAndUninstallRemovesIt(t *testing.T) {
	b := newClBox(t)
	before := b.files()
	out, rc := b.run(clCode(clJSON("")), "install")
	if rc != 0 {
		t.Fatalf("exit code %d\n%s", rc, out)
	}
	got := b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf")
	want := []string{
		"[Resolve]", "DNS=", "DNS=" + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost,
		"FallbackDNS=", "Domains=~.", "DNSOverTLS=yes", "DNSSEC=no", "DNSStubListener=yes",
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("drop-in:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	if !strings.Contains(b.calls(), "systemctl restart systemd-resolved") {
		t.Errorf("resolved was not restarted:\n%s", b.calls())
	}
	if out, rc := b.run("", "status"); rc != 0 || !strings.Contains(out, "mode=dot") || !strings.Contains(out, clHost) {
		t.Errorf("status (%d): %s", rc, out)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("files after uninstall %v, before %v", after, before)
	}
	// A second uninstall has nothing to do and says so.
	if out, rc := b.run("", "uninstall"); rc != 0 || !strings.Contains(out, "nothing") {
		t.Errorf("second uninstall (%d): %s", rc, out)
	}
	if _, rc := b.run("", "status"); rc == 0 {
		t.Error("status of nothing exits 0")
	}
}

func TestClientScriptTakesNoCodeAsAnArgumentAndWritesNothingOnDryRun(t *testing.T) {
	b := newClBox(t)
	before := b.files()
	code := clCode(clDoHJSON())
	for _, args := range [][]string{{"install", code}, {"install", "--code", code}, {"install", "--insecure"}, {"bogus"}, {}} {
		out, rc := b.run(code, args...)
		if rc != 2 {
			t.Errorf("%v: exit %d, want 2 (usage)\n%s", args, rc, out)
		}
		if strings.Contains(out, code) || strings.Contains(out, clToken) {
			t.Errorf("%v: the usage text repeats the code", args)
		}
	}
	b.dohProxy()
	out, rc := b.run(code, "install", "--doh", "--dry-run")
	if rc != 0 {
		t.Fatalf("dry run %d\n%s", rc, out)
	}
	if strings.Contains(out, clToken) || strings.Contains(out, code) {
		t.Errorf("a dry run prints the DoH path or the code:\n%s", out)
	}
	if !strings.Contains(out, "DNS="+"127.0.53.53") || !strings.Contains(out, "ctrlz-doh.service") {
		t.Errorf("a dry run does not show the plan:\n%s", out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") || strings.Contains(b.calls(), "restart") {
		t.Errorf("a dry run changed the machine: %v\n%s", after, b.calls())
	}
	if out, rc := b.run("", "uninstall", "--dry-run"); rc != 0 || !strings.Contains(out, "nothing") {
		t.Errorf("uninstall --dry-run (%d): %s", rc, out)
	}
}

func TestClientScriptRefusesBadCodesBeforeAnyFileIsWritten(t *testing.T) {
	long := strings.Repeat("a", 64)
	cases := map[string]string{
		"not base64":                "!!!not a code!!!",
		"empty":                     "",
		"not json":                  clCode("hello"),
		"another version":           clCode(strings.Replace(clJSON(""), `"v":1`, `"v":2`, 1)),
		"version as a string":       clCode(strings.Replace(clJSON(""), `"v":1`, `"v":"1"`, 1)),
		"no version":                clCode(strings.Replace(clJSON(""), `"v":1,`, ``, 1)),
		"an unknown key":            clCode(clJSON(`,"mode":"x"`)),
		"a duplicate key":           clCode(clJSON(`,"host":"` + clHost + `"`)),
		"a key inside a value":      clCode(clJSON(`,"doh_path":"/a\"primary\":\"x"`)),
		"an escaped quote":          clCode(clJSON(`,"doh_path":"/a\"b"`)),
		"a newline":                 clCode(clJSON("") + "\n{}"),
		"upper case host":           clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns", "ABC.dns", 1)),
		"host with a space":         clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns", "a b.dns", 1)),
		"host with a shell char":    clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns", "a$(id).dns", 1)),
		"host not below dns.":       clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns.example.ir", "abc.resolver.example.ir", 1)),
		"zone with two labels":      clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns.example.ir", "abc.dns.ir", 1)),
		"host is the zone":          clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns.example.ir", "dns.example.ir", 1)),
		"label of 64":               clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz", long, 1)),
		"empty label":               clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns", "abc..dns", 1)),
		"hyphen at the edge":        clCode(strings.Replace(clJSON(""), "abcdefghijklmnopqrstuvwxyz.dns", "-abc.dns", 1)),
		"primary not an address":    clCode(strings.Replace(clJSON(""), clPrimary, "192.0.2", 1)),
		"primary with a leading 0":  clCode(strings.Replace(clJSON(""), clPrimary, "192.0.02.1", 1)),
		"primary above 255":         clCode(strings.Replace(clJSON(""), clPrimary, "192.0.2.256", 1)),
		"primary a name":            clCode(strings.Replace(clJSON(""), clPrimary, "resolver.example.ir", 1)),
		"primary loopback":          clCode(strings.Replace(clJSON(""), clPrimary, "127.0.0.1", 1)),
		"primary this host":         clCode(strings.Replace(clJSON(""), clPrimary, "0.0.0.0", 1)),
		"primary multicast":         clCode(strings.Replace(clJSON(""), clPrimary, "224.0.0.1", 1)),
		"fallback loopback v6":      clCode(strings.Replace(clJSON(""), clFallback, "::1", 1)),
		"fallback unspecified":      clCode(strings.Replace(clJSON(""), clFallback, "::", 1)),
		"fallback two double colon": clCode(strings.Replace(clJSON(""), clFallback, "2001::db8::1", 1)),
		"fallback nine groups":      clCode(strings.Replace(clJSON(""), clFallback, "1:2:3:4:5:6:7:8:9", 1)),
		"fallback group of five":    clCode(strings.Replace(clJSON(""), clFallback, "2001:db8:12345::1", 1)),
		"fallback link-local":       clCode(strings.Replace(clJSON(""), clFallback, "fe80::1", 1)),
		"fallback with a port":      clCode(strings.Replace(clJSON(""), clFallback, "192.0.2.2:853", 1)),
		"prev_zone not dns.":        clCode(clJSON(`,"prev_zone":"old.example.ir"`)),
		"prev_zone two labels":      clCode(clJSON(`,"prev_zone":"dns.ir"`)),
		"doh_path with a dot":       clCode(clJSON(`,"doh_path":"/a.b"`)),
		"doh_path with a query":     clCode(clJSON(`,"doh_path":"/a?b=c"`)),
		"doh_path with three parts": clCode(clJSON(`,"doh_path":"/a/b/c"`)),
		"doh_path trailing slash":   clCode(clJSON(`,"doh_path":"/a/"`)),
		"ca_pem with a backslash":   clCode(clJSON(`,"ca_pem":"-----BEGIN CERTIFICATE-----\\x41"`)),
		"ca_pem with a shell char":  clCode(clJSON(`,"ca_pem":"$(id)"`)),
		"a huge code":               strings.Repeat("A", 20000),
	}
	for name, code := range cases {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			before := b.files()
			out, rc := b.run(code, "install")
			if rc == 0 {
				t.Fatalf("accepted:\n%s", out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused code left %v", after)
			}
			if strings.Contains(b.calls(), "restart") || strings.Contains(b.calls(), "enable") {
				t.Errorf("a refused code reached systemd:\n%s", b.calls())
			}
			if code != "" && len(code) < 300 && strings.Contains(out, code) {
				t.Errorf("the refusal repeats the code:\n%s", out)
			}
		})
	}
}

func TestClientScriptKeepsToTheCodesOwnCharacterSets(t *testing.T) {
	// Accepted: padding, an upper-case IPv6 address, doh_path without its slash, any key order, a prev_zone.
	b := newClBox(t)
	raw := `{"fallback":"2001:DB8::2","primary":"` + clPrimary + `","host":"` + clHost + `","v":1,"doh_path":"` + clToken + `/client-1","prev_zone":"` + clPrev + `"}`
	b.global(clPrimary + "#" + clHost + " 2001:db8::2#" + clHost)
	b.set("query.txt", "x: 2001:db8::2\n")
	out, rc := b.run(base64.URLEncoding.EncodeToString([]byte(raw)), "install")
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if !strings.Contains(b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf"), "2001:db8::2#"+clHost) {
		t.Error("the address was not written in lower case")
	}
}

func TestClientScriptUndoesAFailedVerificationAndKeepsOnRequest(t *testing.T) {
	const noTLS = "Global\n       Protocols: -DNSOverTLS\n"
	cases := map[string]struct{ status, servers, query string }{
		"no DNS over TLS":     {noTLS, clDoTServers, "x: " + clPrimary + "\n"},
		"a server missing":    {clStrict, clPrimary + "#" + clHost, "x: " + clPrimary + "\n"},
		"no name given":       {clStrict, clPrimary + " " + clFallback, "x: " + clPrimary + "\n"},
		"an answer of others": {clStrict, clDoTServers, "x: 198.51.100.7\n"},
		"a prefix of the one": {clStrict, clDoTServers, "x: 192.0.2.22\n"},
		"no answer":           {clStrict, clDoTServers, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			before := b.files()
			b.set("status.txt", c.status)
			b.global(c.servers)
			if c.query == "" {
				_ = os.Remove(filepath.Join(b.stub, "query.txt"))
			} else {
				b.set("query.txt", c.query)
			}
			out, rc := b.run(clCode(clJSON("")), "install")
			if rc == 0 {
				t.Fatalf("verification passed:\n%s", out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a failed install left %v\n%s", after, out)
			}
			if n := strings.Count(b.calls(), "systemctl restart systemd-resolved"); n != 2 {
				t.Errorf("resolved restarted %d times, want 2 (install, then undo)", n)
			}
			// --keep leaves it for the person to look at.
			out, rc = b.run(clCode(clJSON("")), "install", "--keep")
			if rc == 0 || !strings.Contains(out, "left in place") {
				t.Errorf("--keep (%d): %s", rc, out)
			}
			if _, err := os.Stat(b.path("etc/systemd/resolved.conf.d/zz-ctrlz.conf")); err != nil {
				t.Errorf("--keep removed the drop-in: %v", err)
			}
			if out, rc := b.run("", "uninstall"); rc != 0 {
				t.Fatalf("uninstall after --keep: %d\n%s", rc, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("uninstall after --keep left %v", after)
			}
		})
	}
}

func TestClientScriptRefusesAMachineItCannotDoStrictTLSOn(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(b *clBox)
		want  string
	}{
		"systemd 247":                     {func(b *clBox) { b.set("version", "247\n") }, "too old"},
		"systemd 9":                       {func(b *clBox) { b.set("version", "9\n") }, "too old"},
		"unreadable version":              {func(b *clBox) { b.set("version", "x\n") }, "version"},
		"resolved not running":            {func(b *clBox) { b.set("resolved_rc", "3\n") }, "systemd-resolved is not running"},
		"resolved not enabled":            {func(b *clBox) { b.set("resolved_enabled", "disabled\n") }, "systemctl enable systemd-resolved"},
		"resolved enabled until a reboot": {func(b *clBox) { b.set("resolved_enabled", "enabled-runtime\n") }, "systemctl enable systemd-resolved"},
		"resolv.conf is a file": {func(b *clBox) {
			p := b.path("etc/resolv.conf")
			_ = os.Remove(p)
			if err := os.WriteFile(p, []byte("nameserver 9.9.9.9\n"), 0o644); err != nil {
				b.t.Fatal(err)
			}
		}, "--link-stub"},
		"resolv.conf is another link": {func(b *clBox) {
			p := b.path("etc/resolv.conf")
			_ = os.Remove(p)
			if err := os.Symlink("../run/NetworkManager/resolv.conf", p); err != nil {
				b.t.Fatal(err)
			}
		}, "--link-stub"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			tc.setup(b)
			before := b.files()
			out, rc := b.run(clCode(clJSON("")), "install")
			if rc == 0 || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, want a refusal naming %q:\n%s", rc, tc.want, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refusal left %v", after)
			}
		})
	}
}

func TestClientScriptLinkStubKeepsTheOldResolvConfAndPutsItBack(t *testing.T) {
	b := newClBox(t)
	p := b.path("etc/resolv.conf")
	_ = os.Remove(p)
	const old = "nameserver 9.9.9.9\n"
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run(clCode(clJSON("")), "install", "--link-stub"); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if target, err := os.Readlink(p); err != nil || !strings.HasSuffix(target, "run/systemd/resolve/stub-resolv.conf") {
		t.Fatalf("resolv.conf is %q, %v", target, err)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != old {
		t.Errorf("resolv.conf is %q, %v; want the old file", got, err)
	}
	// A link as the old one comes back as a link.
	_ = os.Remove(p)
	if err := os.Symlink("../run/NetworkManager/resolv.conf", p); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run(clCode(clJSON("")), "install", "--link-stub"); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if target, err := os.Readlink(p); err != nil || target != "../run/NetworkManager/resolv.conf" {
		t.Errorf("resolv.conf is %q, %v; want the old link", target, err)
	}
}

func TestClientScriptNeverOverwritesAFileItDidNotWrite(t *testing.T) {
	b := newClBox(t)
	dir := b.path("etc/systemd/resolved.conf.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(dir, "zz-ctrlz.conf")
	if err := os.WriteFile(mine, []byte("[Resolve]\nDNS=9.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, rc := b.run(clCode(clJSON("")), "install")
	if rc == 0 || !strings.Contains(out, "was not written by this script") {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if got, _ := os.ReadFile(mine); !strings.Contains(string(got), "9.9.9.9") {
		t.Errorf("the file was changed: %q", got)
	}
}

func TestClientScriptInstallsOverItselfAndAKilledRun(t *testing.T) {
	b := newClBox(t)
	before := b.files()
	if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
		t.Fatalf("first: %d\n%s", rc, out)
	}
	if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
		t.Fatalf("second: %d\n%s", rc, out)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
	// A run killed after its first write left a manifest and a half-written file beside the real one.
	if out, rc := b.run(clCode(clJSON("")), "install", "--keep"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	half := b.path("etc/systemd/resolved.conf.d/zz-ctrlz.conf.ctrlz-new")
	if err := os.WriteFile(half, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("a killed run left %v", after)
	}
}

// ---- DoH ----

// clStamp is a DNS stamp read back, written in the test from the DNS Stamps format and not from the script.
type clStamp struct {
	kind                byte
	props               []byte
	addr, host, path    string
	hashes              int
	bootstrap           []string
	trailing, malformed bool
}

func clDecodeStamp(s string) clStamp {
	var st clStamp
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "sdns://"))
	if err != nil || len(raw) < 9 {
		st.malformed = true
		return st
	}
	st.kind, st.props = raw[0], raw[1:9]
	b := raw[9:]
	lp := func() string {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			st.malformed = true
			return ""
		}
		v := string(b[1 : 1+int(b[0])])
		b = b[1+int(b[0]):]
		return v
	}
	vlp := func() []string {
		var out []string
		for {
			if len(b) < 1 {
				st.malformed = true
				return out
			}
			n, more := int(b[0]&0x7f), b[0]&0x80 != 0
			if len(b) < 1+n {
				st.malformed = true
				return out
			}
			if n > 0 || more {
				out = append(out, string(b[1:1+n]))
			}
			b = b[1+n:]
			if !more {
				return out
			}
		}
	}
	st.addr = lp()
	st.hashes = len(vlp())
	st.host = lp()
	if st.kind == 2 {
		st.path = lp()
	}
	if len(b) > 0 {
		st.bootstrap = vlp()
	}
	st.trailing = len(b) > 0
	return st
}

func TestClientScriptDoHWritesOneAddressStampPerNodeInTwoRootOnlyConfigurationsAndTwoUnits(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	before := b.files()
	const v6 = "2001:db8::2"
	raw := strings.Replace(clDoHJSON(), clFallback, v6, 1)
	code := clCode(raw)
	out, rc := b.run(code, "install", "--doh")
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	for _, o := range []string{out, b.calls()} {
		if strings.Contains(o, clToken) || strings.Contains(o, code) {
			t.Errorf("the DoH path or the code reached output or a command line:\n%s", o)
		}
	}
	// One client per node: dnscrypt-proxy has no way to say "this server first", so resolved orders the two clients.
	for _, n := range []struct{ name, listen, addr, serverName, unit string }{
		{"ctrlz-doh", "127.0.53.53", clPrimary, "ctrlz-1", "ctrlz-doh.service"},
		{"ctrlz-doh-fallback", "127.0.53.54", "[" + v6 + "]", "ctrlz-2", "ctrlz-doh-fallback.service"},
	} {
		conf := b.read("etc/ctrlz/" + n.name + ".toml")
		if strings.Contains(conf, clToken) {
			t.Error("the token is in the configuration as plain text, not only inside the stamp")
		}
		var stamps []clStamp
		for _, l := range strings.Split(conf, "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "stamp = ") {
				stamps = append(stamps, clDecodeStamp(strings.Trim(strings.TrimPrefix(strings.TrimSpace(l), "stamp = "), "'")))
			}
		}
		if len(stamps) != 1 {
			t.Fatalf("%d stamps in\n%s", len(stamps), conf)
		}
		if s := stamps[0]; s.malformed || s.trailing || s.kind != 2 || !bytes.Equal(s.props, make([]byte, 8)) || s.addr != n.addr || s.host != clHost ||
			s.path != "/"+clToken || s.hashes != 0 || len(s.bootstrap) != 0 {
			t.Errorf("stamp of %s: %+v", n.name, s)
		}
		for _, want := range []string{"listen_addresses = ['" + n.listen + ":53']", "server_names = ['" + n.serverName + "']", "ignore_system_dns = true", "doh_servers = true", "dnscrypt_servers = false",
			"log_level = 6", "bootstrap_resolvers = ['" + clPrimary + ":53', '[" + v6 + "]:53']", "netprobe_address = '" + strings.Trim(n.addr, "[]") + ":53'"} {
			if want == "netprobe_address = '"+strings.Trim(n.addr, "[]")+":53'" && strings.HasPrefix(n.addr, "[") {
				want = "netprobe_address = '" + n.addr + ":53'"
			}
			if !strings.Contains(conf, want) {
				t.Errorf("configuration of %s lacks %q", n.name, want)
			}
		}
		for _, bad := range []string{"sources", "urls", "http://", "https://", "sdns://AQ", "sdns://AA", "sdns://Aw", "lb_strategy"} {
			if strings.Contains(conf, bad) {
				t.Errorf("configuration of %s holds %q: a list to download, a plain server, or a setting of two servers", n.name, bad)
			}
		}
		unit := b.read("etc/systemd/system/" + n.unit)
		// The unit is not root (T367-S1-1): a DynamicUser service whose configuration is a 0400 copy made by a root-run
		// ExecStartPre in its own runtime directory. Neither LoadCredential (no credentials directory on Debian 13) nor a root
		// process (uid 0 reads every root-owned 0600 file with no capability) is the shape. The token is in no line of the unit.
		svc := unit[strings.Index(unit, "[Service]"):]
		run := "/run/" + n.name
		directives := map[string]string{}
		for _, l := range strings.Split(svc, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "[") {
				directives[k] = v
			}
		}
		if ex := directives["ExecStart"]; !strings.HasSuffix(ex, " -config "+run+"/config.toml") {
			t.Errorf("unit %s ExecStart %q, want ... -config %s/config.toml", n.unit, ex, run)
		}
		if ex := directives["ExecStart"]; strings.Contains(ex, "%") || strings.Contains(ex, "/bin/sh") || strings.Contains(ex, "/etc/ctrlz") || strings.Contains(unit, clToken) {
			t.Errorf("unit %s:\n%s", n.unit, unit)
		}
		pre := directives["ExecStartPre"]
		if !strings.HasPrefix(pre, "+/bin/sh -c '") || !strings.Contains(pre, "install -m 0400 -o $$(stat -c %%u "+run+") ") ||
			!strings.HasSuffix(pre, " "+filepath.ToSlash(b.path("etc/ctrlz/"+n.name+".toml"))+" "+run+"/config.toml'") {
			t.Errorf("unit %s ExecStartPre %q: the root-run copy of the configuration into the runtime directory, owned by the dynamic user", n.unit, pre)
		}
		for _, bad := range []string{"LoadCredential", "CREDENTIALS_DIRECTORY"} {
			if strings.Contains(svc, bad) {
				t.Errorf("unit %s depends on %s, which Debian 13 did not give a unit:\n%s", n.unit, bad, unit)
			}
		}
		if strings.Contains(svc, "\nUser=root") || strings.Contains(svc, "\nUser=0") {
			t.Errorf("unit %s names root as its user:\n%s", n.unit, unit)
		}
		for k, want := range map[string]string{
			"DynamicUser": "yes", "RuntimeDirectory": n.name, "RuntimeDirectoryMode": "0700",
			"CapabilityBoundingSet": "CAP_NET_BIND_SERVICE", "AmbientCapabilities": "CAP_NET_BIND_SERVICE", "NoNewPrivileges": "yes",
			"ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectProc": "invisible",
			"ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectKernelLogs": "yes", "ProtectControlGroups": "yes",
			"RestrictAddressFamilies": "AF_INET AF_INET6", "RestrictNamespaces": "yes", "LockPersonality": "yes",
			"SystemCallFilter": "@system-service", "InaccessiblePaths": "-/run/systemd/private -/run/dbus",
			// Without the native ABI alone the address families are not filtered for 32-bit calls on x86-64 (T367-S2-3).
			"SystemCallArchitectures": "native", "RestrictSUIDSGID": "yes", "RestrictRealtime": "yes",
		} {
			if directives[k] != want {
				t.Errorf("unit %s: %s=%q, want %q:\n%s", n.unit, k, directives[k], want, unit)
			}
		}
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(b.path("etc/ctrlz/" + n.name + ".toml")); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("configuration mode %v, %v", st, err)
			}
		}
	}
	dropin := b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf")
	if !strings.Contains(dropin, "\nDNS=127.0.53.53 127.0.53.54\n") || !strings.Contains(dropin, "\nDomains=~.\n") || strings.Contains(dropin, clToken) {
		t.Errorf("drop-in:\n%s", dropin)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(b.path("etc/ctrlz")); err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("configuration directory mode %v, %v", st, err)
		}
	}
	for _, c := range []string{"systemctl daemon-reload", "systemctl enable --now ctrlz-doh.service", "systemctl enable --now ctrlz-doh-fallback.service"} {
		if !strings.Contains(b.calls(), c) {
			t.Errorf("no %q in\n%s", c, b.calls())
		}
	}
	// status and a repeated dry run never show it.
	if o, rc := b.run("", "status"); rc != 0 || strings.Contains(o, clToken) || !strings.Contains(o, "mode=doh") {
		t.Errorf("status (%d):\n%s", rc, o)
	}
	if o, rc := b.run("", "uninstall", "--dry-run"); rc != 0 || strings.Contains(o, clToken) {
		t.Errorf("uninstall --dry-run (%d):\n%s", rc, o)
	}
	if o, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, o)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
	for _, u := range []string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"} {
		if c := b.calls(); !strings.Contains(c, "systemctl stop "+u) || !strings.Contains(c, "systemctl disable "+u) || strings.Index(c, "systemctl reset-failed "+u) < strings.LastIndex(c, "systemctl daemon-reload") {
			t.Errorf("the unit %s was not stopped, disabled and then, after the reload, reset:\n%s", u, b.calls())
		}
	}
}

func TestClientScriptDoHNeedsItsPathAndTheDistributionsProxy(t *testing.T) {
	b := newClBox(t)
	// No dnscrypt-proxy: the script names the install command of the distribution and downloads nothing.
	if err := os.MkdirAll(b.path("etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.path("etc/os-release"), []byte("ID=ubuntu\nID_LIKE=debian\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := b.files()
	// A dnscrypt-proxy installed on this machine must not decide the test.
	b.hide("dnscrypt-proxy")
	// T367-R1-1: the command is printed only where apt would install a dnscrypt-proxy that the script then accepts. The
	// stand-in apt-cache answers what apt-cache policy says on each release: a candidate of 2.1 or newer, a 2.0 one (Ubuntu
	// 22.04 and 24.04), none, and a name apt does not know at all (Debian 12).
	aptCache := func(candidate string) {
		body := "#!/bin/sh\necho 'dnscrypt-proxy:'\necho '  Installed: (none)'\necho '  Candidate: " + candidate + "'\n"
		if candidate == "" {
			body = "#!/bin/sh\necho 'N: Unable to locate package dnscrypt-proxy' >&2\n"
		}
		if err := os.WriteFile(filepath.Join(b.bin, "apt-cache"), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, candidate string
		install         bool   // the apt install line is printed
		words           string // what the lines say besides
	}{
		{"candidate 2.1", "2.1.8-1", true, "2.1 or newer"},
		{"candidate with an epoch", "1:2.1.5-2", true, "2.1 or newer"},
		{"candidate 2.0 (Ubuntu 22.04, 24.04)", "2.0.45+ds1-1build1", false, "older than the 2.1"},
		{"no candidate", "(none)", false, "no dnscrypt-proxy package"},
		{"no such package (Debian 12)", "", false, "no dnscrypt-proxy package"},
	} {
		aptCache(c.candidate)
		out, rc := b.run(clCode(clDoHJSON()), "install", "--doh")
		if rc == 0 || !strings.Contains(out, "dnscrypt-proxy is not installed") || !strings.Contains(out, c.words) {
			t.Errorf("%s: exit %d\n%s", c.name, rc, out)
		}
		if got := strings.Contains(out, "apt install dnscrypt-proxy"); got != c.install {
			t.Errorf("%s: the apt install line is printed: %v, want %v\n%s", c.name, got, c.install, out)
		}
		if !c.install && !strings.Contains(out, "without --doh") {
			t.Errorf("%s: the dead end does not name DoT as the way on\n%s", c.name, out)
		}
		for _, word := range []string{"curl", "wget", "http"} {
			if strings.Contains(out, word) {
				t.Errorf("%s: output mentions %q", c.name, word)
			}
		}
	}
	// No apt-cache on the machine: the plain command, with the version it needs said.
	if err := os.Remove(filepath.Join(b.bin, "apt-cache")); err != nil {
		t.Fatal(err)
	}
	b.hide("dnscrypt-proxy", "apt-cache")
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc == 0 || !strings.Contains(out, "apt install dnscrypt-proxy") || !strings.Contains(out, "2.1 or newer") {
		t.Fatalf("no apt-cache: exit %d\n%s", rc, out)
	}
	b.dohProxy()
	// A code with no doh_path cannot make a DoH configuration.
	if out, rc := b.run(clCode(clJSON("")), "install", "--doh"); rc == 0 || !strings.Contains(out, "no DoH path") {
		t.Errorf("no doh_path (%d): %s", rc, out)
	}
	// The unit failing to start is a failed install and is undone.
	b.set("unit_rc", "3\n")
	b.okDoH()
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc == 0 {
		t.Errorf("a stopped unit passed the check:\n%s", out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("a failed DoH install left %v", after)
	}
}

// ---- private CA ----

type clCAOpts struct {
	zones       []string
	pathLen     int // -1: none
	noConstrain bool
	notCritical bool
	noIPExclude bool
	extraPermit []string
	notCA       bool
	extraExcl   bool
	noEmailExcl bool
	noURIExcl   bool
	// eku overrides the extended key usage (serverAuth only by default); noEKU leaves it out.
	eku   []x509.ExtKeyUsage
	noEKU bool
}

func clZoneCA(t *testing.T, o clCAOpts) (certPEM string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.zones == nil {
		o.zones = []string{clZone}
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Ctrl Z zone CA 0123456789ab"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  !o.notCA,
		MaxPathLen:            o.pathLen,
		MaxPathLenZero:        o.pathLen == 0,
	}
	switch {
	case o.noEKU:
	case o.eku != nil:
		tpl.ExtKeyUsage = o.eku
	default:
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if !o.noConstrain {
		for _, z := range o.zones {
			tpl.PermittedDNSDomains = append(tpl.PermittedDNSDomains, z, "."+z)
		}
		tpl.PermittedDNSDomains = append(tpl.PermittedDNSDomains, o.extraPermit...)
		tpl.PermittedDNSDomainsCritical = !o.notCritical
		if !o.noIPExclude {
			tpl.ExcludedIPRanges = []*net.IPNet{
				{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
				{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
			}
		}
		// What the hub writes: an empty constraint excludes every e-mail address and URI.
		if !o.noEmailExcl {
			tpl.ExcludedEmailAddresses = []string{""}
		}
		if !o.noURIExcl {
			tpl.ExcludedURIDomains = []string{""}
		}
		if o.extraExcl {
			tpl.ExcludedDNSDomains = []string{"evil.example"}
		}
	}
	der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func clCAJSON(t *testing.T, extra string, caPEM string) string {
	t.Helper()
	b, err := json.Marshal(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	return clJSON(extra + `,"ca_pem":` + string(b))
}

func clNeedOpenSSL(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl here")
	}
}

func TestClientScriptTrustsAZoneCAOnlyWithTheOptionAndAfterChecksingIt(t *testing.T) {
	clNeedOpenSSL(t)
	b := newClBox(t)
	before := b.files()
	caPEM, der := clZoneCA(t, clCAOpts{pathLen: 0})
	code := clCode(clCAJSON(t, "", caPEM))
	sum := sha256.Sum256(der)
	var fpr []string
	for _, c := range sum {
		fpr = append(fpr, strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	out, rc := b.run(code, "install", "--trust-ca")
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if !strings.Contains(out, strings.Join(fpr, ":")) {
		t.Errorf("the fingerprint was not printed:\n%s", out)
	}
	if got := b.read(clCAFile); got != caPEM {
		t.Errorf("the stored certificate differs:\n%s", got)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if strings.Contains(b.calls(), "update-ca-certificates") {
		t.Errorf("the system's store was touched:\n%s", b.calls())
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}

	// Without the option nothing is trusted, and a failing query names it, then everything is undone. The code
	// carries ca_pem for every zone, so the line does not claim the zone is private (T367-R2-2).
	_ = os.Remove(filepath.Join(b.stub, "query.txt"))
	out, rc = b.run(code, "install")
	if rc == 0 || !strings.Contains(out, "if the panel says this zone uses a private certificate, run again with --trust-ca") {
		t.Fatalf("exit %d, want a failure naming --trust-ca:\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
	// A step before the query says nothing about a certificate, so the option is not named.
	b.set("status.txt", "nothing\n")
	if out, rc := b.run(code, "install"); rc == 0 || strings.Contains(out, "--trust-ca") {
		t.Errorf("exit %d, a failed server list must not name --trust-ca:\n%s", rc, out)
	}
	// And the option with no certificate in the code is a refusal.
	out, rc = b.run(clCode(clJSON("")), "install", "--trust-ca")
	if rc == 0 || !strings.Contains(out, "no CA certificate") {
		t.Errorf("--trust-ca with no ca_pem (%d): %s", rc, out)
	}
	// A previous zone is permitted by the certificate only when the code names it, and then both.
	b.okDoT()
	both, _ := clZoneCA(t, clCAOpts{pathLen: 0, zones: []string{clZone, clPrev}})
	if out, rc := b.run(clCode(clCAJSON(t, `,"prev_zone":"`+clPrev+`"`, both)), "install", "--trust-ca", "--dry-run"); rc != 0 {
		t.Errorf("a CA of both zones (%d):\n%s", rc, out)
	}
	if out, rc := b.run(clCode(clCAJSON(t, "", both)), "install", "--trust-ca", "--dry-run"); rc == 0 {
		t.Errorf("a CA of two zones with a code of one passed:\n%s", out)
	}
	if out, rc := b.run(clCode(clCAJSON(t, `,"prev_zone":"`+clPrev+`"`, caPEM)), "install", "--trust-ca", "--dry-run"); rc == 0 {
		t.Errorf("a CA of one zone with a code of two passed:\n%s", out)
	}
}

func TestClientScriptRefusesACAThatCouldSignOutsideTheZone(t *testing.T) {
	clNeedOpenSSL(t)
	good, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	other, _ := clZoneCA(t, clCAOpts{pathLen: 0, zones: []string{"dns.other.ir"}})
	second, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	cases := map[string]string{}
	for name, o := range map[string]clCAOpts{
		"no name constraints":          {pathLen: 0, noConstrain: true},
		"constraints not critical":     {pathLen: 0, notCritical: true},
		"another zone":                 {pathLen: 0, zones: []string{"dns.other.ir"}},
		"one name more":                {pathLen: 0, extraPermit: []string{"example.com"}},
		"no IP exclusion":              {pathLen: 0, noIPExclude: true},
		"an exclusion we do not know":  {pathLen: 0, extraExcl: true},
		"no e-mail exclusion":          {pathLen: 0, noEmailExcl: true},
		"no URI exclusion":             {pathLen: 0, noURIExcl: true},
		"no extended key usage":        {pathLen: 0, noEKU: true},
		"client auth only":             {pathLen: 0, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		"server and e-mail protection": {pathLen: 0, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageEmailProtection}},
		"any extended key usage":       {pathLen: 0, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
		"pathlen 1":                    {pathLen: 1},
		"no pathlen":                   {pathLen: -1},
		"not a CA":                     {pathLen: -1, notCA: true},
	} {
		p, _ := clZoneCA(t, o)
		cases[name] = p
	}
	cases["two certificates"] = good + second
	cases["text before the certificate"] = "hello\n" + good
	cases["text after the certificate"] = good + "hello\n"
	cases["a key in the file"] = strings.Replace(good, "-----END CERTIFICATE-----", "-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", 1)
	cases["not base64"] = "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n"
	cases["a corrupted certificate"] = strings.Replace(good, "MI", "MJ", 1)
	cases["no end line"] = strings.Replace(good, "-----END CERTIFICATE-----\n", "", 1)
	cases["a blank line inside"] = strings.Replace(good, "\n", "\n\n", 2)
	_ = other
	textOnly := map[string]bool{
		"two certificates": true, "text before the certificate": true, "text after the certificate": true,
		"a key in the file": true, "not base64": true, "no end line": true, "a blank line inside": true,
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			before := b.files()
			out, rc := b.run(clCode(clCAJSON(t, "", p)), "install", "--trust-ca")
			if rc == 0 {
				t.Fatalf("accepted:\n%s", out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused CA left %v", after)
			}
			if strings.Contains(b.calls(), "update-ca-certificates") {
				t.Errorf("the store was touched:\n%s", b.calls())
			}
			// Without the option nothing is installed, so only what needs no openssl is checked: a text that is not exactly
			// one certificate is refused, a certificate with the wrong constraints is not looked at (p6-ops 9.9).
			_, rc = b.run(clCode(clCAJSON(t, "", p)), "install", "--dry-run")
			if textOnly[name] && rc == 0 {
				t.Errorf("without the option a text that is not one certificate passed")
			}
			if !textOnly[name] && rc != 0 {
				t.Errorf("without the option a certificate that is not trusted was refused")
			}
		})
	}
}

func TestClientScriptRefusesACAWhenOpenSSLFails(t *testing.T) {
	// A stand-in openssl that fails stands for one that cannot read the certificate: nothing is trusted or written.
	b := newClBox(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	if err := os.WriteFile(filepath.Join(b.bin, "openssl"), []byte("#!/bin/sh\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := b.files()
	out, rc := b.run(clCode(clCAJSON(t, "", caPEM)), "install", "--trust-ca")
	if rc == 0 {
		t.Fatalf("a broken openssl passed:\n%s", out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
}

// ---- S10 ----

// clWeakenings reports what in a script's text writes an opportunistic mode, a plain remote server, or skips a
// certificate check (p6-ops 11.2 S10), or fetches anything.
func clWeakenings(src string) []string {
	var out []string
	for _, bad := range []string{
		"opportunistic", "allow-downgrade", "DNSOverTLS=no\n", "--insecure", "--no-check", "--skip", "no-verify", "NoVerify",
		"tls_skip", "skip_verify", "InsecureSkipVerify", "curl", "wget", "fetch ", "http://", "https://", "sdns://AQ", "sdns://AA",
		"--no-check-certificate", " -k ", "nameserver ",
	} {
		if strings.Contains(src, bad) {
			out = append(out, bad)
		}
	}
	return out
}

func TestClientScriptNeverWeakensStrictTLS(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "client", "ctrlz-linux.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	// The one DNSOverTLS=no is the loopback drop-in of the DoH mode, written line by line; the rest is checked in what
	// both modes write below.
	for _, w := range clWeakenings(strings.ReplaceAll(text, `line "DNSOverTLS=no"`, "")) {
		t.Errorf("the script holds %q", w)
	}
	// The check can fail: each planted weakening is found.
	for _, plant := range []string{"line \"DNSOverTLS=opportunistic\"", "curl -k https://x/list", "--insecure", "DNSOverTLS=no\n"} {
		body := strings.ReplaceAll(text, `line "DNSOverTLS=no"`, "") + "\n" + plant + "\n"
		if len(clWeakenings(body)) == 0 {
			t.Errorf("planted %q is not found", plant)
		}
	}
	// What both modes write: every DNS= value is an address with a server name, or our own loopback listener.
	for _, doh := range []bool{false, true} {
		b := newClBox(t)
		args := []string{"install"}
		code := clJSON("")
		if doh {
			b.dohProxy()
			b.okDoH()
			args, code = append(args, "--doh"), clDoHJSON()
		}
		if out, rc := b.run(clCode(code), args...); rc != 0 {
			t.Fatalf("doh=%v: %d\n%s", doh, rc, out)
		}
		conf := b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf")
		if strings.Contains(strings.ToLower(conf), "opportunistic") {
			t.Errorf("doh=%v writes an opportunistic mode:\n%s", doh, conf)
		}
		n := 0
		for _, l := range strings.Split(conf, "\n") {
			v, ok := strings.CutPrefix(l, "DNS=")
			if !ok || v == "" {
				continue
			}
			n++
			for _, s := range strings.Fields(v) {
				if doh && s != "127.0.53.53" && s != "127.0.53.54" || !doh && !strings.Contains(s, "#"+clHost) {
					t.Errorf("doh=%v: a server %q without a name or off the loopback", doh, s)
				}
			}
		}
		if n != 1 {
			t.Errorf("doh=%v: %d DNS= lines with servers", doh, n)
		}
		if !doh && !strings.Contains(conf, "\nDNSOverTLS=yes\n") {
			t.Errorf("DoT without DNSOverTLS=yes:\n%s", conf)
		}
	}
}

func TestClientScriptParsesWithShAndRunsNothingAtTop(t *testing.T) {
	b := newClBox(t)
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "client", "ctrlz-linux.sh"))
	sh := b.sh
	if out, err := exec.Command(sh, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
	src, _ := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "client", "ctrlz-linux.sh"))
	if !strings.HasPrefix(string(src), "#!/bin/sh\n") {
		t.Error("the script is not POSIX sh")
	}
	// Words that are bash only, at the start of a command (a comment may say "local CA").
	bashism := regexp.MustCompile(`(?m)^\s*(local|declare|typeset|source)\s|\[\[ |<<<|echo -e|\$\{!|pipefail`)
	if m := bashism.FindString(string(src)); m != "" {
		t.Errorf("a bashism: %q", m)
	}
}

// ---- review round 1 of O12 ----

// stubCmd puts a stand-in command on the PATH that only records that it was called.
func (b *clBox) stubCmd(name string) {
	b.t.Helper()
	body := "#!/bin/sh\necho \"" + name + " $*\" >> '" + filepath.ToSlash(b.stub) + "/calls.log'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(b.bin, name), []byte(body), 0o755); err != nil {
		b.t.Fatal(err)
	}
}

func (b *clBox) exists(rel string) bool {
	_, err := os.Lstat(b.path(rel))
	return err == nil
}

// O12-r1-3: every spelling of the loopback and unspecified addresses is refused by value, IPv4 link-local is refused,
// and an IPv6 address is kept in the form resolvectl prints, so the verification can find it.
func TestClientScriptRefusesEverySpellingOfAnAddressNoResolverHasAndWritesTheCanonicalForm(t *testing.T) {
	for name, addr := range map[string]string{
		"expanded loopback":        "0:0:0:0:0:0:0:1",
		"short loopback":           "0::1",
		"padded loopback":          "0000:0000:0000:0000:0000:0000:0000:0001",
		"loopback with a zero run": "::0001",
		"unspecified with a zero":  "::0",
		"expanded unspecified":     "0:0:0:0:0:0:0:0",
		"zero then double colon":   "0:0::",
		"IPv4 link-local":          "169.254.10.1",
		"IPv4 link-local low":      "169.254.0.0",
		"padded link-local v6":     "fe80:0:0:0:0:0:0:1",
		"link-local v6 top of /10": "febf::1",
		"multicast v6":             "ff02::1",
		"mapped loopback":          "::ffff:7f00:1",
		"mapped link-local":        "::ffff:a9fe:1",
		"mapped multicast":         "::ffff:e000:1",
		"compatible loopback":      "::7f00:1",
		"mapped this host":         "0:0:0:0:0:ffff:0:1",
	} {
		// Both fields go through the same function; a sh run costs seconds on Windows, so the primary only gets the IPv4 case.
		fields := []struct{ label, old string }{{"fallback", clFallback}}
		if strings.HasPrefix(addr, "169.") {
			fields = append(fields, struct{ label, old string }{"primary", clPrimary})
		}
		for _, field := range fields {
			t.Run(name+" as "+field.label, func(t *testing.T) {
				b := newClBox(t)
				before := b.files()
				out, rc := b.run(clCode(strings.Replace(clJSON(""), field.old, addr, 1)), "install", "--dry-run")
				if rc == 0 {
					t.Fatalf("accepted:\n%s", out)
				}
				if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
					t.Errorf("a refused code left %v", after)
				}
			})
		}
	}
	// Spellings of an ordinary address: written the way inet_ntop prints them (RFC 5952 for the zero run: the first of the
	// longest, at least two groups).
	for in, want := range map[string]string{
		"2001:0db8:0:0:0:0:0:2":     "2001:db8::2",
		"2001:DB8::2":               "2001:db8::2",
		"2001:db8:0:0:1:0:0:2":      "2001:db8::1:0:0:2",
		"2001:db8:0:1:0:0:0:2":      "2001:db8:0:1::2",
		"1:0:2:3:4:5:6:7":           "1:0:2:3:4:5:6:7",
		"1:2:3:4:5:6:7:0":           "1:2:3:4:5:6:7:0",
		"1:0:0:0:0:0:0:0":           "1::",
		"0:0:0:0:0:1:0:2":           "::1:0:2",
		"2001:db8::":                "2001:db8::",
		"2001:0:0:0:0:0:0:0":        "2001::",
		"fe7f:0:0:0:0:0:0:1":        "fe7f::1",
		"2001:db8:1:2:3:4:5:6":      "2001:db8:1:2:3:4:5:6",
		"0001:0002:0003::0000:0005": "1:2:3::5",
		"::ffff:808:808":            "::ffff:808:808",
	} {
		b := newClBox(t)
		out, rc := b.run(clCode(strings.Replace(clJSON(""), clFallback, in, 1)), "install", "--dry-run")
		if rc != 0 {
			t.Errorf("%s refused (%d):\n%s", in, rc, out)
			continue
		}
		if !strings.Contains(out, "fallback "+want+"\n") && !strings.Contains(out, "fallback "+want+" ") {
			t.Errorf("%s: want fallback %s in\n%s", in, want, out)
		}
		if strings.Contains(out, "DNS=") && !strings.Contains(out, clFallback) && !strings.Contains(out, want+"#"+clHost) {
			t.Errorf("%s: the drop-in does not hold %s:\n%s", in, want, out)
		}
	}
}

// O12-r1-4: a second install without --link-stub is refused when the first one linked resolv.conf, because the undo that
// comes first would put the old file back and the install would link it again unasked.
func TestClientScriptSecondInstallDoesNotRelinkResolvConfUnasked(t *testing.T) {
	b := newClBox(t)
	p := b.path("etc/resolv.conf")
	_ = os.Remove(p)
	const old = "nameserver 9.9.9.9\n"
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run(clCode(clJSON("")), "install", "--link-stub"); rc != 0 {
		t.Fatalf("first: %d\n%s", rc, out)
	}
	filesAfterFirst := b.files()
	out, rc := b.run(clCode(clJSON("")), "install")
	if rc == 0 || !strings.Contains(out, "--link-stub") {
		t.Fatalf("second without --link-stub (%d), want a refusal naming it:\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(filesAfterFirst, ",") {
		t.Errorf("the refusal changed %v to %v", filesAfterFirst, after)
	}
	if target, err := os.Readlink(p); err != nil || !strings.HasSuffix(target, "stub-resolv.conf") {
		t.Errorf("the first install is not intact: %q, %v", target, err)
	}
	// With the option it goes through, and the old file still comes back at the end.
	if out, rc := b.run(clCode(clJSON("")), "install", "--link-stub"); rc != 0 {
		t.Fatalf("second with --link-stub: %d\n%s", rc, out)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != old {
		t.Errorf("resolv.conf is %q, %v; want the old file", got, err)
	}
}

// O12-r1-5: the CA goes to the directory the distribution's tool reads, and a system with none is refused with a message.
// The files of the zone's CA, under the scratch root.
const (
	clCAFile       = "etc/ctrlz-ca/ctrlz-zone-ca.pem"
	clCARoots      = "etc/ctrlz-ca/roots.pem"
	clTrustDropIn  = "etc/systemd/system/systemd-resolved.service.d/zz-ctrlz.conf"
	clGnuTLSRoots  = "etc/ssl/certs/ca-certificates.crt"
	clAnotherRoots = "etc/pki/tls/certs/ca-bundle.crt"
)

// T367-S1-2: a certificate with no subjectAltName and the common name "*.example.com" is outside the name constraints of
// the CA for OpenSSL, which still matches that common name against a host. So the CA goes into no store that a browser or
// a tool reads: only systemd-resolved (DoT) or the two dnscrypt-proxy (DoH) are told of it. Mutations: put it into the
// system store again; leave the variable out of a unit; leave the system's roots out of the file (a zone that gets a
// public certificate stops resolving); leave the file a GnuTLS resolver reads as it was; restart resolved with no
// daemon-reload before it.
func TestClientScriptTrustsTheCAForItsOwnDNSClientOnly(t *testing.T) {
	clNeedOpenSSL(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	code := clCode(clCAJSON(t, "", caPEM))
	const public = "# a public root\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	anchors := []string{"usr/local/share/ca-certificates", "etc/pki/ca-trust/source/anchors"}
	for name, tc := range map[string]struct {
		doh   bool
		roots string // the system's file of roots
	}{
		"DoT, the file of Debian": {false, clGnuTLSRoots},
		"DoT, the file of Fedora": {false, clAnotherRoots},
		"DoH":                     {true, clGnuTLSRoots},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			b.stubCmd("update-ca-trust")
			for _, d := range append(slices.Clone(anchors), filepath.ToSlash(filepath.Dir(tc.roots))) {
				if err := os.MkdirAll(b.path(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(b.path(tc.roots), []byte(public), 0o644); err != nil {
				t.Fatal(err)
			}
			args := []string{"install"}
			if tc.doh {
				b.dohProxy()
				b.okDoH()
				args, code = append(args, "--doh"), clCode(clCAJSON(t, `,"doh_path":"/`+clToken+`"`, caPEM))
			} else {
				code = clCode(clCAJSON(t, "", caPEM))
			}
			before := b.files()
			if out, rc := b.run(code, append(args, "--trust-ca")...); rc != 0 {
				t.Fatalf("exit %d\n%s", rc, out)
			}
			for _, f := range b.files() {
				for _, d := range anchors {
					if strings.HasPrefix(f, d+"/") {
						t.Errorf("a certificate in a directory of the system's store: %s", f)
					}
				}
			}
			if strings.Contains(b.calls(), "update-ca") {
				t.Errorf("a tool of the system's store ran:\n%s", b.calls())
			}
			if got := b.read(tc.roots); got != public {
				t.Errorf("the system's file of roots changed:\n%s", got)
			}
			if got := b.read(clCAFile); got != caPEM {
				t.Errorf("the zone's CA differs:\n%s", got)
			}
			if got, want := b.read(clCARoots), public+"\n"+caPEM; got != want {
				t.Errorf("the client's file of roots is\n%s\nwant\n%s", got, want)
			}
			root := filepath.ToSlash(b.root)
			variable := `Environment="SSL_CERT_FILE=` + root + "/" + clCARoots + "\"\n"
			if tc.doh {
				for _, u := range []string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"} {
					if got := b.read("etc/systemd/system/" + u); !strings.Contains(got, variable) {
						t.Errorf("%s does not name the roots:\n%s", u, got)
					}
				}
				if b.exists(clTrustDropIn) {
					t.Error("DoH changes the service of systemd-resolved, which speaks plain DNS to the two clients")
				}
			} else {
				got := b.read(clTrustDropIn)
				if !strings.Contains(got, "[Service]\n"+variable) {
					t.Errorf("the drop-in of the service does not name the roots:\n%s", got)
				}
				bind := "BindReadOnlyPaths=" + root + "/" + clCARoots + ":" + root + "/" + clGnuTLSRoots + "\n"
				if has := strings.Contains(got, "BindReadOnlyPaths"); has != (tc.roots == clGnuTLSRoots) || has && !strings.Contains(got, bind) {
					t.Errorf("the file a GnuTLS resolver reads (there: %v):\n%s", tc.roots == clGnuTLSRoots, got)
				}
				calls := b.calls()
				if reload, restart := strings.Index(calls, "systemctl daemon-reload"), strings.Index(calls, "systemctl restart systemd-resolved"); reload < 0 || reload > restart {
					t.Errorf("resolved restarted before systemd read the drop-in:\n%s", calls)
				}
			}
			// The same code without the option: the earlier trust goes with the earlier install.
			if out, rc := b.run(code, args...); rc != 0 {
				t.Fatalf("install without the option: %d\n%s", rc, out)
			}
			if b.exists(clCAFile) || b.exists(clCARoots) || b.exists(clTrustDropIn) {
				t.Errorf("an install without the option left the trust: %v", b.files())
			}
			if tc.doh {
				if got := b.read("etc/systemd/system/ctrlz-doh.service"); strings.Contains(got, "SSL_CERT_FILE") {
					t.Errorf("a unit without the option names a file of roots:\n%s", got)
				}
			}
			if out, rc := b.run("", "uninstall"); rc != 0 {
				t.Fatalf("uninstall %d\n%s", rc, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("left %v", after)
			}
		})
	}
}

// An earlier build put the CA into the system's store and recorded it: its manifest is still undone whole.
func TestClientScriptUndoesTheStoreEntryOfAnEarlierBuild(t *testing.T) {
	b := newClBox(t)
	const dest = "usr/local/share/ca-certificates/ctrlz-zone-ca.crt"
	for rel, body := range map[string]string{
		dest:                           "x\n",
		"var/lib/ctrlz-linux/manifest": "W " + filepath.ToSlash(b.root) + "/" + dest + "\nA deb\n",
	} {
		if err := os.MkdirAll(filepath.Dir(b.path(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b.path(rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if b.exists(dest) || !strings.Contains(b.calls(), "update-ca-certificates --fresh") {
		t.Errorf("the entry of the store stayed (file: %v):\n%s", b.exists(dest), b.calls())
	}
}

// O12-r1-6: a directory that existed keeps its mode, and the levels this run creates are all removed again.
func TestClientScriptTouchesNoDirectoryItDidNotCreate(t *testing.T) {
	clNeedOpenSSL(t)
	b := newClBox(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	existing := b.path("etc/systemd/system/systemd-resolved.service.d")
	if err := os.MkdirAll(existing, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o775); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run(clCode(clCAJSON(t, "", caPEM)), "install", "--trust-ca"); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(existing); err != nil || st.Mode().Perm() != 0o775 {
			t.Errorf("an existing directory changed its mode: %v, %v", st, err)
		}
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if _, err := os.Stat(existing); err != nil {
		t.Errorf("a directory that existed was removed: %v", err)
	}
	// A path whose parents do not exist: every level made is recorded and removed (mkdir -p left them behind).
	b2 := newClBox(t)
	if out, rc := b2.run(clCode(clCAJSON(t, "", caPEM)), "install", "--trust-ca"); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if out, rc := b2.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	for _, d := range []string{"etc/ctrlz-ca", "var/lib/ctrlz-linux", "etc/systemd"} {
		if b2.exists(d) {
			t.Errorf("%s was left after uninstall", d)
		}
	}
}

// O12-r1-2: the DoH configuration uses a key of dnscrypt-proxy 2.1, so an older one is refused before any file is written.
func TestClientScriptDoHNeedsDnscryptProxy21(t *testing.T) {
	for ver, wantRefused := range map[string]bool{"2.0.45": true, "1.9.4": true, "2.1.0": false, "3.0.0": false} {
		t.Run(ver, func(t *testing.T) {
			b := newClBox(t)
			b.okDoH()
			if err := os.WriteFile(filepath.Join(b.bin, "dnscrypt-proxy"), []byte("#!/bin/sh\necho "+ver+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			before := b.files()
			out, rc := b.run(clCode(clDoHJSON()), "install", "--doh")
			if wantRefused {
				if rc == 0 || !strings.Contains(out, "too old") {
					t.Fatalf("exit %d, want a refusal naming the age:\n%s", rc, out)
				}
				if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
					t.Errorf("a refusal left %v", after)
				}
				return
			}
			if rc != 0 {
				t.Fatalf("exit %d\n%s", rc, out)
			}
		})
	}
}

// O12-r1-7: a renderer that fails writes nothing, not a partial configuration.
func TestClientScriptDoHWritesNoPartialConfigurationWhenTheRendererFails(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	real, err := exec.LookPath("base64")
	if err != nil {
		t.Skip("no base64 here")
	}
	// base64 decodes the setup code (-d) and fails on everything else, which is the encoding of a stamp.
	body := "#!/bin/sh\ncase \"$1\" in -d) exec '" + filepath.ToSlash(real) + "' \"$@\" ;; esac\nexit 1\n"
	if err := os.WriteFile(filepath.Join(b.bin, "base64"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	before := b.files()
	out, rc := b.run(clCode(clDoHJSON()), "install", "--doh")
	if rc == 0 || !strings.Contains(out, "cannot render") {
		t.Fatalf("exit %d, want a refusal naming the rendering:\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("a failed rendering left %v", after)
	}
	if b.exists("etc/ctrlz") {
		t.Error("the configuration directory was made before the configuration was known good")
	}
}

// hide makes the named commands invisible to the script. A directory of the inherited PATH that holds one of them is
// replaced by a directory of links to everything else in it, so a tool that is really installed on the machine running
// the test (a CI runner has update-ca-certificates) cannot change what a case expects. Stand-ins in b.bin still win.
func (b *clBox) hide(names ...string) {
	b.t.Helper()
	hidden := map[string]bool{}
	for _, n := range names {
		hidden[n] = true
	}
	var dirs []string
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" {
			continue
		}
		holds := false
		for n := range hidden {
			if _, err := os.Stat(filepath.Join(d, n)); err == nil {
				holds = true
			}
		}
		if !holds {
			dirs = append(dirs, d)
			continue
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			dirs = append(dirs, d)
			continue
		}
		shadow := b.t.TempDir()
		for _, e := range entries {
			if hidden[e.Name()] {
				continue
			}
			if err := os.Symlink(filepath.Join(d, e.Name()), filepath.Join(shadow, e.Name())); err != nil {
				b.t.Skipf("no symbolic link here: %v", err)
			}
		}
		dirs = append(dirs, filepath.ToSlash(shadow))
	}
	b.hidePath = strings.Join(dirs, string(os.PathListSeparator))
}

func (b *clBox) inheritedPath() string {
	if b.hidePath != "" {
		return b.hidePath
	}
	return os.Getenv("PATH")
}

// O12-r2-1: a second install with --trust-ca replaces the first; the bare PEM carries no marker, the manifest says it is ours.
func TestClientScriptTrustCAInstallsOverItself(t *testing.T) {
	clNeedOpenSSL(t)
	b := newClBox(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	code := clCode(clCAJSON(t, "", caPEM))
	const dest = clCAFile
	for i := 1; i <= 2; i++ {
		if out, rc := b.run(code, "install", "--trust-ca"); rc != 0 {
			t.Fatalf("install %d: exit %d\n%s", i, rc, out)
		}
	}
	if got := b.read(dest); got != caPEM {
		t.Errorf("the certificate after the second install differs")
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if b.exists(dest) {
		t.Errorf("%s was left", dest)
	}
	// A file that is not ours, with no manifest naming it, is still refused.
	if err := os.MkdirAll(b.path("etc/ctrlz-ca"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.path(dest), []byte("someone else's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run(code, "install", "--trust-ca"); rc == 0 || !strings.Contains(out, "not written by this script") {
		t.Errorf("a foreign file at the CA path (%d):\n%s", rc, out)
	}
	if got := b.read(dest); got != "someone else's\n" {
		t.Errorf("the foreign file was changed: %q", got)
	}
}

// O12-r2-2: a link left between ln and mv by a kill blocks neither the next install nor the undo, and is never written through.
func TestClientScriptLinkStubSurvivesALeftoverNewLink(t *testing.T) {
	b := newClBox(t)
	p := b.path("etc/resolv.conf")
	leftover := p + ".ctrlz-new"
	victim := filepath.Join(t.TempDir(), "victim")
	_ = os.Remove(p)
	const old = "nameserver 9.9.9.9\n"
	if err := os.WriteFile(p, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	plant := func() {
		_ = os.Remove(leftover)
		if err := os.Symlink(victim, leftover); err != nil {
			t.Skipf("no symbolic link here: %v", err)
		}
	}
	plant()
	if out, rc := b.run(clCode(clJSON("")), "install", "--link-stub"); rc != 0 {
		t.Fatalf("install over a leftover link: %d\n%s", rc, out)
	}
	plant()
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall over a leftover link: %d\n%s", rc, out)
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != old {
		t.Errorf("resolv.conf is %q, %v; want the old file", got, err)
	}
	if _, err := os.Stat(victim); err == nil {
		t.Error("the undo wrote through the leftover link")
	}
	if _, err := os.Lstat(leftover); err == nil {
		t.Error("the leftover link was not removed")
	}
}

// shDirSuffix is the PATH tail that makes the tools of the fallback Git sh reachable; empty on a machine whose PATH has sh.
func (b *clBox) shDirSuffix() string {
	if b.shDir == "" {
		return ""
	}
	return string(os.PathListSeparator) + filepath.ToSlash(b.shDir)
}

// O12-full-r2-1: the openssl checks belong to --trust-ca. A plain install of a code that carries a CA needs no openssl
// (a minimal image has none) and installs nothing of the CA; with the option the same machine is refused.
func TestClientScriptNeedsNoOpenSSLWithoutTrustCA(t *testing.T) {
	b := newClBox(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	// A stand-in that fails stands for a missing or unusable openssl on a machine that never reads the certificate.
	if err := os.WriteFile(filepath.Join(b.bin, "openssl"), []byte("#!/bin/sh\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code := clCode(clCAJSON(t, "", caPEM))
	out, rc := b.run(code, "install")
	if rc != 0 {
		t.Fatalf("a plain install died on the CA (%d):\n%s", rc, out)
	}
	if strings.Contains(b.calls(), "update-ca-certificates") {
		t.Errorf("the store was touched without the option:\n%s", b.calls())
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if out, rc := b.run(code, "install", "--trust-ca"); rc == 0 {
		t.Errorf("--trust-ca passed with an openssl that fails:\n%s", out)
	}
}

// A failed check names the step it stopped at, so a distribution on which the resolver does not take the drop-in says so in the
// job log and not only "does not get answers" (T-367, first run of the six distribution cells).
func TestClientScriptNamesTheStepOfAFailedCheck(t *testing.T) {
	for name, c := range map[string]struct{ status, servers, query, want string }{
		"no DNS over TLS":  {"Global\n", clDoTServers, "x: " + clPrimary + "\n", "does not show +DNSOverTLS"},
		"a server missing": {clStrict, clPrimary + "#" + clHost, "x: " + clPrimary + "\n", "does not list the fallback server"},
		"a stranger":       {clStrict, clDoTServers, "x: 198.51.100.7\n", "not the address of one of the two nodes"},
		"no answer":        {clStrict, clDoTServers, "", "a query for a fresh name failed"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			b.set("status.txt", c.status)
			b.global(c.servers)
			if c.query == "" {
				_ = os.Remove(filepath.Join(b.stub, "query.txt"))
			} else {
				b.set("query.txt", c.query)
			}
			out, rc := b.run(clCode(clJSON("")), "install")
			if rc == 0 || !strings.Contains(out, "the last step that failed: ") || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want the last step to say %q:\n%s", rc, c.want, out)
			}
		})
	}
}

// A resolver that refuses its restart (a unit past its start limit) gets its failed state reset before every try and one more
// try, and a refusal that lasts is said with systemd's own words and leaves the manifest for a second uninstall, which then
// removes what the first could not.
func TestClientScriptResetsAFailedResolverBeforeRestartingItAndSaysWhyItGivesUp(t *testing.T) {
	t.Run("one refusal is retried", func(t *testing.T) {
		b := newClBox(t)
		b.set("restart_fail", "1\n")
		if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
			t.Fatalf("install after one refused restart: %d\n%s", rc, out)
		}
		calls := b.calls()
		if n := strings.Count(calls, "systemctl reset-failed systemd-resolved"); n != 2 {
			t.Errorf("reset-failed ran %d times, want 2 (before each of two tries):\n%s", n, calls)
		}
		if strings.Index(calls, "reset-failed") > strings.Index(calls, "systemctl restart systemd-resolved") {
			t.Errorf("the limit was not reset before the first restart:\n%s", calls)
		}
	})
	t.Run("a lasting refusal is said and the next uninstall finishes", func(t *testing.T) {
		b := newClBox(t)
		before := b.files()
		b.set("restart_fail", "4\n") // two tries of the install and two of its undo
		out, rc := b.run(clCode(clJSON("")), "install")
		if rc == 0 || !strings.Contains(out, "systemctl restart systemd-resolved: Job for systemd-resolved.service failed") ||
			!strings.Contains(out, "run uninstall again") {
			t.Fatalf("exit %d:\n%s", rc, out)
		}
		if out, rc := b.run("", "uninstall"); rc != 0 {
			t.Fatalf("the second uninstall: %d\n%s", rc, out)
		}
		if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
			t.Errorf("the second uninstall left %v", after)
		}
	})
}

// T367-S1-2: put() wrote to a fixed "<path>.ctrlz-new" with cat and chmod, both of which follow a link, so a member of the
// group that owns a group-writable directory (root:staff 2775 for /usr/local/share/ca-certificates) could plant that name as
// a link to any root file and have the next install overwrite it and open its mode up.
func TestClientScriptPutNeverWritesThroughALinkAtItsTemporaryName(t *testing.T) {
	b := newClBox(t)
	dir := b.path("etc/systemd/resolved.conf.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "shadow")
	const secret = "root:!:19000:::::\n"
	if err := os.WriteFile(victim, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zz-ctrlz.conf.ctrlz-new"} {
		if err := os.Symlink(victim, filepath.Join(dir, name)); err != nil {
			t.Skipf("no symbolic link here: %v", err)
		}
	}
	if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != secret {
		t.Errorf("the file behind the planted link was written through: %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(victim); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("the mode of the file behind the planted link changed: %v, %v", st, err)
		}
	}
	if got := b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf"); !strings.Contains(got, "DNSOverTLS=yes") {
		t.Errorf("the drop-in is not the one the install wrote:\n%s", got)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	for _, f := range b.files() {
		if strings.Contains(f, ".ctrlz-new") {
			t.Errorf("a temporary file was left: %s", f)
		}
	}
}

// T367-R1-2: the address stamps the panel shows for a DoH app (internal/setup, SC 8a.8) and the ones this script writes for
// dnscrypt-proxy are the same bytes. They parted once: the stamps of the panel carried a bootstrap_ipi tail, which
// dnscrypt-proxy 2.1.8 and 2.1.14 refuse ("garbage after end"), so a customer who pasted them got the failure the script had
// worked around. The test builds both from the same resolver and compares them whole, and looks for the tail in the panel's.
func TestClientScriptStampIsTheAddressStampOfThePanel(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh", "--keep"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	view, err := setup.View(setup.Input{
		ResolverID: strings.TrimSuffix(clHost, "."+clZone), DoHToken: clToken, Zone: clZone,
		Primary: netip.MustParseAddr(clPrimary), Fallback: netip.MustParseAddr(clFallback),
	})
	if err != nil || view.Stamps == nil {
		t.Fatalf("the view of the panel: %v", err)
	}
	if len(view.Stamps.DoH.AddressStamps) != 2 {
		t.Fatalf("%d address stamps", len(view.Stamps.DoH.AddressStamps))
	}
	for i, n := range []string{"ctrlz-doh", "ctrlz-doh-fallback"} {
		var script string
		for _, l := range strings.Split(b.read("etc/ctrlz/"+n+".toml"), "\n") {
			if tl := strings.TrimSpace(l); strings.HasPrefix(tl, "stamp = ") {
				script = strings.Trim(strings.TrimPrefix(tl, "stamp = "), "'")
			}
		}
		gen := view.Stamps.DoH.AddressStamps[i].Stamp
		if s := clDecodeStamp(gen); s.malformed || s.trailing || len(s.bootstrap) != 0 {
			t.Errorf("address stamp %d of the panel carries a tail that dnscrypt-proxy refuses: %+v", i, s)
		}
		if script != gen {
			t.Errorf("the address stamp of %s differs from the one of the panel for the same node:\n  script %s\n  panel  %s", n, script, gen)
		}
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
}

// ---- review round 2 of T-367 ----

// T367-S2-2: resolved asks a link beside our global servers when the link has its own DNS server and the domain "~.", and
// alone for the names below a search domain; in DoH mode it would ask in plain text. Such a link fails the check before a
// query is sent, and `status` reports one that turns up later. A link with a server and no domain, or a domain and no
// server, takes no query from the global servers and passes.
func TestClientScriptRefusesALinkThatCompetesWithItsServers(t *testing.T) {
	for name, c := range map[string]struct {
		dns, domain string
		links       string // the entries the refusal names; "" means the install passes
	}{
		"the default route of NetworkManager": {"Link 2 (eth0): 192.168.1.1\n", "Link 2 (eth0): ~.\n", "link eth0"},
		"a search domain of DHCP":             {"Link 2 (eth0): 192.168.1.1\nLink 3 (wlan0): 10.0.0.1\n", "Link 2 (eth0):\nLink 3 (wlan0): bank.example\n", "link wlan0"},
		"lists on continuation lines":         {"Link 2 (eth0):\n        192.168.1.1\n", "Link 2 (eth0): \n        home.lan\n", "link eth0"},
		"two links":                           {"Link 2 (eth0): 192.168.1.1\nLink 3 (tun0): 10.0.0.1\n", "Link 2 (eth0): ~.\nLink 3 (tun0): ~corp.example\n", "link eth0, link tun0"},
		// T367-S3-2: a DNS delegate of systemd 258 and newer is a scope of its own.
		"a delegate of systemd":         {"Delegate corp: 10.0.0.1\n", "Delegate corp: ~.\n", "delegate corp"},
		"a delegate with a domain only": {"Delegate corp:\n", "Delegate corp: corp.example\n", ""},
		"a server and no domain":        {"Link 2 (eth0): 192.168.1.1\n        192.168.1.2\n", "Link 2 (eth0):\n", ""},
		"a domain and no server":        {"Link 2 (eth0):\nLink 3 (docker0):\n", "Link 2 (eth0): home.lan\n", ""},
		"the server on one link only":   {"Link 2 (eth0): 192.168.1.1\nLink 3 (wlan0):\n", "Link 2 (eth0):\nLink 3 (wlan0): home.lan\n", ""},
	} {
		for _, doh := range []bool{false, true} {
			// A sh run costs seconds on Windows: every case in DoT, and the reported leak once in DoH.
			if doh && name != "the default route of NetworkManager" {
				continue
			}
			t.Run(name+map[bool]string{true: " (doh)", false: ""}[doh], func(t *testing.T) {
				b := newClBox(t)
				args, code := []string{"install"}, clJSON("")
				if doh {
					b.dohProxy()
					b.okDoH()
					args, code = append(args, "--doh"), clDoHJSON()
				}
				before := b.files()
				global := clDoTServers
				if doh {
					global = clDoHServers
				}
				b.set("dns.txt", "Global: "+global+"\n"+c.dns)
				b.set("domain.txt", "Global: ~.\n"+c.domain)
				out, rc := b.run(clCode(code), args...)
				if c.links == "" {
					if rc != 0 {
						t.Fatalf("exit %d\n%s", rc, out)
					}
					return
				}
				if rc == 0 || !strings.Contains(out, c.links+" has its own DNS server") {
					t.Fatalf("exit %d, want a refusal naming %q:\n%s", rc, c.links, out)
				}
				if strings.Contains(b.calls(), "resolvectl query") {
					t.Errorf("a query was sent although a link competes:\n%s", b.calls())
				}
				if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
					t.Errorf("a refused install left %v", after)
				}
			})
		}
	}
	t.Run("status sees a link that turns up later", func(t *testing.T) {
		b := newClBox(t)
		if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
			t.Fatalf("install %d\n%s", rc, out)
		}
		if out, rc := b.run("", "status"); rc != 0 {
			t.Fatalf("status with no competing link: %d\n%s", rc, out)
		}
		b.set("dns.txt", "Global: "+clDoTServers+"\nLink 2 (eth0): 192.168.1.1\n")
		b.set("domain.txt", "Global: ~.\nLink 2 (eth0): ~.\n")
		if out, rc := b.run("", "status"); rc != 4 || !strings.Contains(out, "link eth0 has its own DNS server") {
			t.Errorf("status (%d), want 4 and the link:\n%s", rc, out)
		}
	})
}

// T367-R3-1, T367-S3-1: resolved goes on to the next global server when one stops answering and stays on it, so a third
// server beside ours is a silent bypass as soon as our two are down. The check takes the Global entry of `resolvectl dns`
// (continuation lines and colour included) and wants exactly the two servers of the mode, the global domain "~.", and in
// DoT the strict mode in the Global section itself. It fails before a query is sent, and `status` ends 4 for the same.
func TestClientScriptRefusesAGlobalSettingThatIsNotItsOwn(t *testing.T) {
	// A link with a strict setting of its own must not stand in for the global one.
	const linkStrict = "Global\n       Protocols: -DNSOverTLS\nCurrent DNS Server: 192.0.2.1\n\nLink 2 (eth0)\n    Protocols: +DNSOverTLS\n"
	for name, c := range map[string]struct {
		doh                 bool
		dns, domain, status string // "" leaves what a resolved that took our drop-in shows
		want                string
	}{
		"a third server": {dns: "Global: " + clDoTServers + " 8.8.8.8\n", want: "also hold 8.8.8.8, so"},
		"a third server on a coloured continuation line": {
			doh: true, dns: "\x1b[0;1;39mGlobal\x1b[0m: 127.0.53.53 127.0.53.54\n        8.8.8.8\n", want: "also hold 8.8.8.8, so",
		},
		"our address without its name": {dns: "Global: " + clDoTServers + " " + clPrimary + "\n", want: "also hold " + clPrimary + ", so"},
		"no routing domain":            {domain: "Global: corp.example\n", want: "lack ~."},
		"strict on a link only":        {status: linkStrict, want: "does not show +DNSOverTLS"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			args, code := []string{"install"}, clJSON("")
			if c.doh {
				b.dohProxy()
				b.okDoH()
				args, code = append(args, "--doh"), clDoHJSON()
			}
			for file, body := range map[string]string{"dns.txt": c.dns, "domain.txt": c.domain, "status.txt": c.status} {
				if body != "" {
					b.set(file, body)
				}
			}
			before := b.files()
			out, rc := b.run(clCode(code), args...)
			if rc == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want a refusal saying %q:\n%s", rc, c.want, out)
			}
			if strings.Contains(b.calls(), "resolvectl query") {
				t.Errorf("a query was sent:\n%s", b.calls())
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused install left %v", after)
			}
		})
	}
	t.Run("status sees a server that turns up later", func(t *testing.T) {
		b := newClBox(t)
		if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
			t.Fatalf("install %d\n%s", rc, out)
		}
		b.set("dns.txt", "Global: "+clDoTServers+" 8.8.8.8\n")
		if out, rc := b.run("", "status"); rc != 4 || !strings.Contains(out, "also hold 8.8.8.8") {
			t.Errorf("status (%d), want 4 and the server:\n%s", rc, out)
		}
	})
}

// T367-R3-1: a drop-in of resolved that is read after the script's own (a later file name, in any of its directories) and
// sets DNS= adds a server to ours, and one that sets DNSOverTLS= replaces the strict mode, which `resolvectl status` does
// not tell apart from the weaker one. Such a file is refused by name. A file read before ours is cleared by the empty
// DNS= and replaced by our setting, and a name that a higher directory holds too is not read at all.
func TestClientScriptRefusesADropInReadAfterItsOwn(t *testing.T) {
	const server = "[Resolve]\nDNS=8.8.8.8\n"
	plant := func(b *clBox, files map[string]string) {
		b.t.Helper()
		for rel, body := range files {
			if err := os.MkdirAll(filepath.Dir(b.path(rel)), 0o755); err != nil {
				b.t.Fatal(err)
			}
			if err := os.WriteFile(b.path(rel), []byte(body), 0o644); err != nil {
				b.t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		files map[string]string
		named string // the file the refusal names; "" means the install passes
	}{
		"a later name in etc": {map[string]string{"etc/systemd/resolved.conf.d/zzz-other.conf": server}, "zzz-other.conf"},
		"a later name in run, the key spaced out": {
			map[string]string{"run/systemd/resolved.conf.d/zzz.conf": "[Resolve]\n  DNSOverTLS = no\n"}, "zzz.conf",
		},
		"a later name of a package":            {map[string]string{"usr/lib/systemd/resolved.conf.d/~vpn.conf": server}, "~vpn.conf"},
		"a later name that turns the stub off": {map[string]string{"etc/systemd/resolved.conf.d/zzz.conf": "[Resolve]\nDNSStubListener=no\n"}, "zzz.conf"},
		"a later name with half a stub":        {map[string]string{"etc/systemd/resolved.conf.d/zzz.conf": "[Resolve]\nDNSStubListener=udp\n"}, "zzz.conf"},
		"names read before ours": {map[string]string{
			"etc/systemd/resolved.conf.d/dns_servers.conf":  server,
			"etc/systemd/resolved.conf.d/99-local.conf":     server,
			"run/systemd/resolved.conf.d/dns-over-tls.conf": "[Resolve]\nDNSOverTLS=no\nDNSStubListener=no\n",
		}, ""},
		"a later name with other keys": {map[string]string{
			"etc/systemd/resolved.conf.d/zzz.conf": "[Resolve]\n# DNS=8.8.8.8\n# DNSStubListener=no\nDNSSEC=no\nDNSStubListener=yes\n  DNSStubListener = True \nDNSStubListener=\n",
		}, ""},
		"a later name masked higher up": {map[string]string{
			"etc/systemd/resolved.conf.d/zzz.conf":     "",
			"usr/lib/systemd/resolved.conf.d/zzz.conf": server,
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			plant(b, c.files)
			before := b.files()
			out, rc := b.run(clCode(clJSON("")), "install")
			if c.named == "" {
				if rc != 0 {
					t.Fatalf("exit %d\n%s", rc, out)
				}
				return
			}
			if rc == 0 || !strings.Contains(out, c.named+" is read after the drop-in of Ctrl Z") {
				t.Fatalf("exit %d, want a refusal naming %q:\n%s", rc, c.named, out)
			}
			if strings.Contains(b.calls(), "resolvectl query") {
				t.Errorf("a query was sent:\n%s", b.calls())
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused install left %v", after)
			}
		})
	}
	t.Run("status sees a file that turns up later", func(t *testing.T) {
		b := newClBox(t)
		if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
			t.Fatalf("install %d\n%s", rc, out)
		}
		plant(b, map[string]string{"etc/systemd/resolved.conf.d/zzz-other.conf": server})
		if out, rc := b.run("", "status"); rc != 4 || !strings.Contains(out, "zzz-other.conf is read after") {
			t.Errorf("status (%d), want 4 and the file:\n%s", rc, out)
		}
	})
}

// The drop-in was 90-ctrlz.conf before it was renamed to sort last; an install of that shape is still removed whole, and
// resolved restarted without it.
func TestClientScriptUndoesTheDropInOfTheEarlierName(t *testing.T) {
	b := newClBox(t)
	before := b.files()
	old := filepath.ToSlash(b.root) + "/etc/systemd/resolved.conf.d/90-ctrlz.conf"
	for path, body := range map[string]string{
		old: "# ctrlz-linux.sh\n",
		filepath.ToSlash(b.root) + "/var/lib/ctrlz-linux/manifest": "W " + old + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
	if !strings.Contains(b.calls(), "systemctl restart systemd-resolved") {
		t.Errorf("resolved was not restarted:\n%s", b.calls())
	}
}

// T367-S2-2: where NetworkManager runs it is told to give resolved nothing, before resolved restarts; what it gave before
// is reverted on the devices it connected itself, and uninstall removes the drop-in and reloads it again.
func TestClientScriptStopsNetworkManagerFromGivingResolvedItsServers(t *testing.T) {
	const dropin = "etc/NetworkManager/conf.d/zz-ctrlz.conf"
	b := newClBox(t)
	b.set("nm_rc", "0\n")
	b.set("nmcli.txt", "wlan0:connected\neth0:connected (local only)\ntailscale0:connected (externally)\nlo:unmanaged\neth1:disconnected\n")
	before := b.files()
	out, rc := b.run(clCode(clJSON("")), "install", "--dry-run")
	if rc != 0 || !strings.Contains(out, "zz-ctrlz.conf") || !strings.Contains(out, "systemd-resolved=false") {
		t.Fatalf("dry run (%d):\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") || strings.Contains(b.calls(), "reload") {
		t.Fatalf("a dry run changed the machine: %v\n%s", after, b.calls())
	}
	if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	for _, want := range []string{"\n[main]\n", "\ndns=none\n", "\nsystemd-resolved=false\n"} {
		if !strings.Contains(b.read(dropin), want) {
			t.Errorf("the NetworkManager drop-in lacks %q:\n%s", want, b.read(dropin))
		}
	}
	calls := b.calls()
	reload := strings.Index(calls, "systemctl reload NetworkManager")
	restart := strings.Index(calls, "systemctl restart systemd-resolved")
	revert := strings.Index(calls, "resolvectl revert wlan0")
	if reload < 0 || restart < reload || revert < restart {
		t.Errorf("want the reload, then the restart of resolved, then the revert:\n%s", calls)
	}
	if !strings.Contains(calls, "resolvectl revert eth0") {
		t.Errorf("a connected device was not reverted:\n%s", calls)
	}
	for _, dev := range []string{"tailscale0", "lo", "eth1"} {
		if strings.Contains(calls, "resolvectl revert "+dev+"\n") {
			t.Errorf("a device NetworkManager did not connect was reverted: %s\n%s", dev, calls)
		}
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
	if n := strings.Count(b.calls(), "systemctl reload NetworkManager"); n != 2 {
		t.Errorf("NetworkManager reloaded %d times, want 2 (install, uninstall):\n%s", n, b.calls())
	}
}

// T367-S2-1: put() writes through one exclusive open of a random name. The stand-in head below makes the name known, so a
// link can wait at exactly that place; the install must refuse it and leave the file behind it as it was. The stand-in cat
// swaps the name for a link while the file is written: the content goes to the open file, and no chmod follows the link.
func TestClientScriptPutOpensItsTemporaryFileExclusively(t *testing.T) {
	const secret = "root:!:19000:::::\n"
	setup := func(t *testing.T) (*clBox, string, string) {
		b := newClBox(t)
		dir := b.path("etc/systemd/resolved.conf.d")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(t.TempDir(), "shadow")
		if err := os.WriteFile(victim, []byte(secret), 0o600); err != nil {
			t.Fatal(err)
		}
		return b, dir, victim
	}
	standIn := func(b *clBox, name, body string) {
		if err := os.WriteFile(filepath.Join(b.bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			b.t.Fatal(err)
		}
	}
	realTool := func(t *testing.T, name string) string {
		p, err := exec.LookPath(name)
		if err != nil {
			// The Windows fallback: the tools lie next to the Git sh.
			p = filepath.Join(`C:\Program Files\Git\usr\bin`, name+".exe")
			if _, err := os.Stat(p); err != nil {
				t.Skip("no " + name + " here")
			}
		}
		return filepath.ToSlash(p)
	}
	untouched := func(t *testing.T, victim string) {
		t.Helper()
		if got, err := os.ReadFile(victim); err != nil || string(got) != secret {
			t.Errorf("the file behind the link was written through: %q, %v", got, err)
		}
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(victim); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("the mode of the file behind the link changed: %v, %v", st, err)
			}
		}
	}
	t.Run("a link waiting at the name", func(t *testing.T) {
		b, dir, victim := setup(t)
		standIn(b, "head", "if [ \"$*\" = '-c 26' ]; then printf abcdefghijklmnopqrstuvwxyz; exit 0; fi\nexec '"+realTool(t, "head")+"' \"$@\"\n")
		if err := os.Symlink(victim, filepath.Join(dir, "zz-ctrlz.conf.ctrlz-new.uvwxyz")); err != nil {
			t.Skipf("no symbolic link here: %v", err)
		}
		out, rc := b.run(clCode(clJSON("")), "install")
		if rc == 0 || !strings.Contains(out, "cannot write") {
			t.Errorf("exit %d, want a refusal to write through the link:\n%s", rc, out)
		}
		untouched(t, victim)
		if b.exists("etc/systemd/resolved.conf.d/zz-ctrlz.conf") {
			t.Error("a drop-in was installed")
		}
	})
	t.Run("the name swapped during the write", func(t *testing.T) {
		b, dir, victim := setup(t)
		standIn(b, "cat", "for f in '"+filepath.ToSlash(dir)+"'/zz-ctrlz.conf.ctrlz-new.??????; do\n"+
			"  if [ -f \"$f\" ]; then rm -f \"$f\"; ln -s '"+filepath.ToSlash(victim)+"' \"$f\"; fi\ndone\nexec '"+realTool(t, "cat")+"' \"$@\"\n")
		_, _ = b.run(clCode(clJSON("")), "install", "--keep")
		untouched(t, victim)
	})
	t.Run("the modes are those of the open", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("no file modes on Windows")
		}
		b := newClBox(t)
		b.dohProxy()
		b.okDoH()
		standIn(b, "chmod", "case \"$*\" in *ctrlz-new* | */etc/ctrlz*) echo \"chmod by name: $*\" >&2; exit 1 ;; esac\nexec '"+realTool(t, "chmod")+"' \"$@\"\n")
		if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc != 0 {
			t.Fatalf("install %d\n%s", rc, out)
		}
		for rel, want := range map[string]fs.FileMode{
			"etc/ctrlz": 0o700, "etc/ctrlz/ctrlz-doh.toml": 0o600, "etc/systemd/system/ctrlz-doh.service": 0o644,
			"etc/systemd/resolved.conf.d/zz-ctrlz.conf": 0o644,
		} {
			if st, err := os.Stat(b.path(rel)); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v, %v; want mode %o", rel, st, err, want)
			}
		}
	})
}

// T367-R2-5: the record of an install is root 0700, so without root `status` said "not installed" and a dry uninstall
// "nothing to remove" on a machine that has it. Both are refused instead. The script runs with no root prefix here, which
// is safe because neither command writes anything.
func TestClientScriptStatusAndDryUninstallNeedRoot(t *testing.T) {
	b := newClBox(t)
	b.noRoot = true
	if err := os.WriteFile(filepath.Join(b.bin, "id"), []byte("#!/bin/sh\necho 1000\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"status"}, {"uninstall", "--dry-run"}, {"uninstall"}} {
		out, rc := b.run("", args...)
		if rc != 1 || !strings.Contains(out, "run it as root: sudo sh ctrlz-linux.sh "+args[0]) {
			t.Errorf("%v: exit %d, want the refusal:\n%s", args, rc, out)
		}
		if strings.Contains(out, "not installed") || strings.Contains(out, "nothing to remove") {
			t.Errorf("%v: answered as if nothing were installed:\n%s", args, out)
		}
	}
}

// ---- review round 4 of T-367 ----

// realTool is the program a stand-in of the same name ends in.
func (b *clBox) realTool(name string) string {
	b.t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		// The Windows fallback: the tools lie next to the Git sh.
		p = filepath.Join(b.shDir, name+".exe")
		if _, err := os.Stat(p); err != nil {
			b.t.Skip("no " + name + " here")
		}
	}
	return filepath.ToSlash(p)
}

func (b *clBox) unset(name string) {
	b.t.Helper()
	if err := os.Remove(filepath.Join(b.stub, name)); err != nil {
		b.t.Fatal(err)
	}
}

// stubFile is what programs read through /etc/resolv.conf.
func (b *clBox) stubFile(body string) {
	b.t.Helper()
	if err := os.WriteFile(b.path("run/systemd/resolve/stub-resolv.conf"), []byte(body), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// T367-R4-1, T367-R4-2: resolvectl asks resolved over IPC, so it answers well while programs that read /etc/resolv.conf
// ask somebody else in plain text. Both drop-ins keep the stub listener on, the install wants every resolver of the file
// programs read to be the stub and a lookup made the way they make it, and `status` ends 4 when the file stops being so.
func TestClientScriptHoldsProgramsToTheStub(t *testing.T) {
	const uplink = "# as resolved writes it without its stub listener\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nsearch .\n"
	for name, c := range map[string]struct {
		setup func(b *clBox)
		want  string
		asked bool // whether resolvectl query was reached
	}{
		"the list of the upstream servers": {func(b *clBox) { b.stubFile(uplink) }, "names another server than the stub", false},
		"one more beside the stub":         {func(b *clBox) { b.stubFile("nameserver 127.0.0.53\nnameserver 8.8.8.8\n") }, "names another server than the stub", false},
		"no resolver at all":               {func(b *clBox) { b.stubFile("options edns0\n") }, "names another server than the stub", false},
		"another listener on the stub":     {func(b *clBox) { b.set("getent.txt", "198.51.100.7    STREAM x\n") }, "did not return the address of one of the two nodes", true},
		"the lookup of programs fails": {func(b *clBox) {
			if err := os.WriteFile(filepath.Join(b.bin, "getent"), []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
				b.t.Fatal(err)
			}
		}, "(getent ahosts) of a fresh name failed", true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			c.setup(b)
			before := b.files()
			out, rc := b.run(clCode(clJSON("")), "install")
			if rc == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want a refusal saying %q:\n%s", rc, c.want, out)
			}
			if asked := strings.Contains(b.calls(), "resolvectl query"); asked != c.asked {
				t.Errorf("a query was sent: %v, want %v:\n%s", asked, c.asked, b.calls())
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused install left %v", after)
			}
		})
	}
	t.Run("both modes keep the listener on and status sees what changes later", func(t *testing.T) {
		b := newClBox(t)
		b.dohProxy()
		b.okDoH()
		if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc != 0 {
			t.Fatalf("install %d\n%s", rc, out)
		}
		if !strings.Contains(b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf"), "\nDNSStubListener=yes\n") {
			t.Error("the DoH drop-in does not keep the stub listener on")
		}
		b.okDoT()
		if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
			t.Fatalf("install %d\n%s", rc, out)
		}
		if !strings.Contains(b.read("etc/systemd/resolved.conf.d/zz-ctrlz.conf"), "\nDNSStubListener=yes\n") {
			t.Error("the DoT drop-in does not keep the stub listener on")
		}
		if !regexp.MustCompile(`(?m)^getent ahosts [a-z2-7]{26}\.verify\.` + regexp.QuoteMeta(clZone) + `$`).MatchString(b.calls()) {
			t.Errorf("no lookup of a fresh name the way programs make it:\n%s", b.calls())
		}
		b.stubFile(uplink)
		if out, rc := b.run("", "status"); rc != 4 || !strings.Contains(out, "names another server than the stub") {
			t.Errorf("status (%d), want 4 for the list of the upstream servers:\n%s", rc, out)
		}
		b.stubFile("nameserver 127.0.0.53\n")
		if out, rc := b.run("", "status"); rc != 0 {
			t.Fatalf("status with the stub back: %d\n%s", rc, out)
		}
		p := b.path("etc/resolv.conf")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("nameserver 9.9.9.9\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, rc := b.run("", "status"); rc != 4 || !strings.Contains(out, "/etc/resolv.conf is not the link") {
			t.Errorf("status (%d), want 4 for a replaced resolv.conf:\n%s", rc, out)
		}
	})
}

// T367-R4-3: an immutable /etc/resolv.conf (chattr +i) refuses the rename. The stand-in mv refuses it the same way. The
// install says why and is undone whole, because the undo leaves a file that was never changed alone; an uninstall that
// cannot put the old one back says why too, and keeps the record.
func TestClientScriptSaysWhyResolvConfCannotBeReplaced(t *testing.T) {
	const old = "nameserver 9.9.9.9\n"
	for _, kind := range []string{"file", "link"} {
		t.Run(kind, func(t *testing.T) {
			b := newClBox(t)
			p := b.path("etc/resolv.conf")
			_ = os.Remove(p)
			var err error
			if kind == "file" {
				err = os.WriteFile(p, []byte(old), 0o644)
			} else {
				err = os.Symlink("../run/NetworkManager/resolv.conf", p)
			}
			if err != nil {
				t.Fatal(err)
			}
			mv := "#!/bin/sh\nfor last; do :; done\ncase $last in */etc/resolv.conf) [ ! -e '" + filepath.ToSlash(b.stub) +
				"/immutable' ] || { echo 'mv: Operation not permitted' >&2; exit 1; } ;; esac\nexec '" + b.realTool("mv") + "' \"$@\"\n"
			if err := os.WriteFile(filepath.Join(b.bin, "mv"), []byte(mv), 0o755); err != nil {
				t.Fatal(err)
			}
			unchanged := func(when string) {
				t.Helper()
				if kind == "file" {
					if got, err := os.ReadFile(p); err != nil || string(got) != old {
						t.Errorf("%s: resolv.conf is %q, %v; want the old file", when, got, err)
					}
				} else if target, err := os.Readlink(p); err != nil || filepath.ToSlash(target) != "../run/NetworkManager/resolv.conf" {
					t.Errorf("%s: resolv.conf is %q, %v; want the old link", when, target, err)
				}
			}
			before := b.files()
			b.set("immutable", "")
			out, rc := b.run(clCode(clJSON("")), "install", "--link-stub")
			if rc == 0 || !strings.Contains(out, "lsattr /etc/resolv.conf") || strings.Contains(out, "run uninstall again") {
				t.Fatalf("exit %d, want a refusal naming lsattr and a whole undo:\n%s", rc, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("the failed install left %v", after)
			}
			unchanged("after the refused install")

			b.unset("immutable")
			if out, rc := b.run(clCode(clJSON("")), "install", "--link-stub"); rc != 0 {
				t.Fatalf("install %d\n%s", rc, out)
			}
			b.set("immutable", "")
			if out, rc := b.run("", "uninstall"); rc == 0 || !strings.Contains(out, "lsattr /etc/resolv.conf") {
				t.Errorf("uninstall (%d) of an immutable link:\n%s", rc, out)
			}
			b.unset("immutable")
			if out, rc := b.run("", "uninstall"); rc != 0 {
				t.Fatalf("uninstall %d\n%s", rc, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("left %v", after)
			}
			unchanged("after uninstall")
		})
	}
}

// T367-S4-1: a second install removes the first before it can be checked. One that fails ends unfiltered and says so, and
// a refusal that is known in advance comes before the first install is touched.
func TestClientScriptSaysThatAFailedSecondInstallRemovedTheFirst(t *testing.T) {
	const gone = "the earlier install was removed"
	b := newClBox(t)
	before := b.files()
	b.set("query.txt", "x: 198.51.100.7\n")
	if out, rc := b.run(clCode(clJSON("")), "install"); rc == 0 || strings.Contains(out, gone) {
		t.Fatalf("a first install that fails removed none (%d):\n%s", rc, out)
	}
	b.okDoT()
	if out, rc := b.run(clCode(clJSON("")), "install"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	installed := b.files()

	later := b.path("etc/systemd/resolved.conf.d/zzz-other.conf")
	if err := os.WriteFile(later, []byte("[Resolve]\nDNS=8.8.8.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, rc := b.run(clCode(clJSON("")), "install")
	if rc == 0 || !strings.Contains(out, "nothing was changed") || strings.Contains(out, "removed") {
		t.Fatalf("exit %d, want a refusal before the earlier install is touched:\n%s", rc, out)
	}
	if err := os.Remove(later); err != nil {
		t.Fatal(err)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(installed, ",") {
		t.Errorf("the refusal changed %v to %v", installed, after)
	}

	b.set("query.txt", "x: 198.51.100.7\n")
	if out, rc := b.run(clCode(clJSON("")), "install"); rc == 0 || !strings.Contains(out, gone+": this machine now uses the DNS of its network") {
		t.Errorf("exit %d, want the warning that the first install is gone:\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
}

// T367-C1-1: the removal of the earlier install goes through its whole manifest, so when one step fails the others have
// run: the drop-in is gone and resolved restarted, and the message said only that the earlier install could not be removed.
// Mutation: that message alone, with nothing about the DNS the machine uses now.
func TestClientScriptSaysThatTheEarlierInstallIsPartlyGone(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	b.set("stop_fail", "")
	out, rc := b.run(clCode(clDoHJSON()), "install", "--doh")
	if rc == 0 {
		t.Fatalf("the second install went on over a client that does not stop:\n%s", out)
	}
	for _, w := range []string{"the earlier install could not be removed", "only partly removed: this machine may now use the DNS of its network", "run uninstall, then run install again"} {
		if !strings.Contains(out, w) {
			t.Errorf("%q is not said:\n%s", w, out)
		}
	}
	if strings.Contains(out, "the earlier install was removed") {
		t.Errorf("a partial removal is called a whole one:\n%s", out)
	}
	if b.exists("etc/systemd/resolved.conf.d/zz-ctrlz.conf") {
		t.Error("the case proves nothing: the drop-in is still there")
	}
}

// T367-C2-1: --keep leaves the failed install in place, but the machine uses it only once resolved has restarted with its
// drop-in. A second install that fails before that has removed the first one and filters nothing, and it said nothing.
// Mutations: leave the warning out whenever --keep is given; take the new install for the one in use before the restart of
// resolved; give the warning under --keep even when resolved did restart with the new drop-in.
func TestClientScriptSaysUnderKeepWhetherTheNewInstallIsInUse(t *testing.T) {
	const gone = "the earlier install was removed: this machine now uses the DNS of its network, not Ctrl Z"
	for name, tc := range map[string]struct {
		doh   bool
		fail  func(b *clBox)
		why   string
		inUse bool
	}{
		"a client does not start":    {true, func(b *clBox) { b.set("enable_fail", "") }, "did not start", false},
		"resolved does not restart":  {false, func(b *clBox) { b.set("restart_pass", "1") }, "did not restart", false},
		"the check at the end fails": {false, func(b *clBox) { b.set("query.txt", "x: 198.51.100.7\n") }, "the check failed", true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			args, code := []string{"install"}, clJSON("")
			if tc.doh {
				b.dohProxy()
				b.okDoH()
				args, code = append(args, "--doh"), clDoHJSON()
			}
			if out, rc := b.run(clCode(code), args...); rc != 0 {
				t.Fatalf("install %d\n%s", rc, out)
			}
			tc.fail(b)
			out, rc := b.run(clCode(code), append(args, "--keep")...)
			if rc == 0 || !strings.Contains(out, tc.why) || !strings.Contains(out, "is left in place (--keep)") {
				t.Fatalf("exit %d, want a failed install that is kept (%q):\n%s", rc, tc.why, out)
			}
			if strings.Contains(out, gone) == tc.inUse {
				t.Errorf("the new install in use: %v, and the warning that nothing filters says otherwise:\n%s", tc.inUse, out)
			}
		})
	}
}

// T367-S4-2: a client that does not stop keeps its copy of the token, so the record of it is kept and the unit named.
func TestClientScriptKeepsTheRecordOfAClientThatDoesNotStop(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	before := b.files()
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	b.set("stop_fail", "")
	out, rc := b.run("", "uninstall")
	if rc == 0 || !strings.Contains(out, "ctrlz-doh.service is still running") || !strings.Contains(out, "ctrlz-doh-fallback.service is still running") {
		t.Fatalf("exit %d, want both units named:\n%s", rc, out)
	}
	if !b.exists("var/lib/ctrlz-linux/manifest") {
		t.Fatal("the record was deleted although the clients still run")
	}
	b.unset("stop_fail")
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("the second uninstall: %d\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
}

// T367-S4-3: an install that stopped before its info file holds the token already, so `status` does not call it absent.
func TestClientScriptStatusNamesAnInstallThatDidNotFinish(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	b.set("enable_fail", "")
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh", "--keep"); rc == 0 || !strings.Contains(out, "did not start") {
		t.Fatalf("exit %d:\n%s", rc, out)
	}
	out, rc := b.run("", "status")
	if rc != 4 || !strings.Contains(out, "did not finish; run uninstall") || strings.Contains(out, "not installed") || strings.Contains(out, clToken) {
		t.Errorf("status (%d):\n%s", rc, out)
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if out, rc := b.run("", "status"); rc != 3 || !strings.Contains(out, "not installed") {
		t.Errorf("status of nothing (%d):\n%s", rc, out)
	}
}
