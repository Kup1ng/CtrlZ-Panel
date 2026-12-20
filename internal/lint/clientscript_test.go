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
    fi ;;
  is-active)
    case " $* " in
      *" systemd-resolved "*) exit "$(cat '`+slash+`/resolved_rc')" ;;
      *" ctrlz-doh.service "* | *" ctrlz-doh-fallback.service "*) exit "$(cat '`+slash+`/unit_rc')" ;;
    esac ;;
esac
exit 0
`)
	write("resolvectl", calls+`case "$1" in
  status) cat '`+slash+`/status.txt' ;;
  query) cat '`+slash+`/query.txt' 2>/dev/null || exit 1 ;;
esac
`)
	write("sleep", "exit 0\n")
	write("update-ca-certificates", calls+"exit 0\n")
	b.set("version", "255\n")
	b.set("resolved_rc", "0\n")
	b.set("unit_rc", "0\n")
	b.okDoT()
	return b
}

func (b *clBox) set(name, body string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.stub, name), []byte(body), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// okDoT makes the stand-in resolvectl answer as a resolved that took our drop-in.
func (b *clBox) okDoT() {
	b.set("status.txt", "Global\n       Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported\n"+
		"     DNS Servers: "+clPrimary+"#"+clHost+" "+clFallback+"#"+clHost+"\n")
	b.set("query.txt", "x.verify."+clZone+": "+clFallback+"                  -- link: eth0\n")
}

func (b *clBox) okDoH() {
	b.set("status.txt", "Global\n       Protocols: -LLMNR -mDNS DNSSEC=no/unsupported\n     DNS Servers: 127.0.53.53 127.0.53.54\n")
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
	cmd.Env = append(os.Environ(),
		"CTRLZ_LINUX_ROOT="+filepath.ToSlash(b.root),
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
	got := b.read("etc/systemd/resolved.conf.d/90-ctrlz.conf")
	want := []string{
		"[Resolve]", "DNS=", "DNS=" + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost,
		"FallbackDNS=", "Domains=~.", "DNSOverTLS=yes", "DNSSEC=no",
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
	b.set("status.txt", "+DNSOverTLS "+clPrimary+"#"+clHost+" 2001:db8::2#"+clHost+"\n")
	b.set("query.txt", "x: 2001:db8::2\n")
	out, rc := b.run(base64.URLEncoding.EncodeToString([]byte(raw)), "install")
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if !strings.Contains(b.read("etc/systemd/resolved.conf.d/90-ctrlz.conf"), "2001:db8::2#"+clHost) {
		t.Error("the address was not written in lower case")
	}
}

func TestClientScriptUndoesAFailedVerificationAndKeepsOnRequest(t *testing.T) {
	cases := map[string]struct{ status, query string }{
		"no DNS over TLS":     {"DNS Servers: " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", "x: " + clPrimary + "\n"},
		"a server missing":    {"+DNSOverTLS " + clPrimary + "#" + clHost + "\n", "x: " + clPrimary + "\n"},
		"no name given":       {"+DNSOverTLS " + clPrimary + " " + clFallback + "\n", "x: " + clPrimary + "\n"},
		"an answer of others": {"+DNSOverTLS " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", "x: 198.51.100.7\n"},
		"a prefix of the one": {"+DNSOverTLS " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", "x: 192.0.2.22\n"},
		"no answer":           {"+DNSOverTLS " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			before := b.files()
			b.set("status.txt", c.status)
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
			if _, err := os.Stat(b.path("etc/systemd/resolved.conf.d/90-ctrlz.conf")); err != nil {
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
		"systemd 247":          {func(b *clBox) { b.set("version", "247\n") }, "too old"},
		"systemd 9":            {func(b *clBox) { b.set("version", "9\n") }, "too old"},
		"unreadable version":   {func(b *clBox) { b.set("version", "x\n") }, "version"},
		"resolved not running": {func(b *clBox) { b.set("resolved_rc", "3\n") }, "systemd-resolved is not running"},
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
	mine := filepath.Join(dir, "90-ctrlz.conf")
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
	half := b.path("etc/systemd/resolved.conf.d/90-ctrlz.conf.ctrlz-new")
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
	dropin := b.read("etc/systemd/resolved.conf.d/90-ctrlz.conf")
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
		if !strings.Contains(b.calls(), "systemctl disable --now "+u) {
			t.Errorf("the unit %s was not disabled:\n%s", u, b.calls())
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
		Subject:               pkix.Name{CommonName: "ctrlz zone ca test"},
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
	if got := b.read("usr/local/share/ca-certificates/ctrlz-zone-ca.crt"); got != caPEM {
		t.Errorf("the stored certificate differs:\n%s", got)
	}
	if !strings.Contains(b.calls(), "update-ca-certificates \n") && !strings.Contains(b.calls(), "update-ca-certificates\n") {
		t.Errorf("the store was not refreshed:\n%s", b.calls())
	}
	if out, rc := b.run("", "uninstall"); rc != 0 {
		t.Fatalf("uninstall %d\n%s", rc, out)
	}
	if !strings.Contains(b.calls(), "update-ca-certificates --fresh") {
		t.Errorf("the store was not refreshed after removal:\n%s", b.calls())
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}

	// Without the option nothing goes into the store, and a failing check names it, then undoes everything.
	b.set("status.txt", "nothing\n")
	out, rc = b.run(code, "install")
	if rc == 0 || !strings.Contains(out, "--trust-ca") {
		t.Fatalf("exit %d, want a failure naming --trust-ca:\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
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
		conf := b.read("etc/systemd/resolved.conf.d/90-ctrlz.conf")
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

// O12-r1-1: a CA that leaves e-mail addresses or URIs unconstrained, or that is valid for more than TLS servers, would be
// trusted system-wide for them; the three cases are in TestClientScriptRefusesACAThatCouldSignOutsideTheZone, and this
// one pins that the CA our hub writes (all four exclusions, serverAuth only) is still accepted.
func TestClientScriptAcceptsTheCAOurHubWrites(t *testing.T) {
	clNeedOpenSSL(t)
	b := newClBox(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	if out, rc := b.run(clCode(clCAJSON(t, "", caPEM)), "install", "--trust-ca", "--dry-run"); rc != 0 {
		t.Fatalf("the hub's own CA (%d):\n%s", rc, out)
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
func TestClientScriptPutsTheCAWhereTheDistributionsToolReadsIt(t *testing.T) {
	clNeedOpenSSL(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	code := clCode(clCAJSON(t, "", caPEM))
	cases := []struct {
		name, tool string
		dirs       []string
		dest       string // "" means refused
	}{
		{"SUSE", "update-ca-certificates", []string{"etc/pki/trust/anchors"}, "etc/pki/trust/anchors/ctrlz-zone-ca.crt"},
		{"Debian", "update-ca-certificates", nil, "usr/local/share/ca-certificates/ctrlz-zone-ca.crt"},
		{"Red Hat", "update-ca-trust", []string{"etc/pki/ca-trust/source/anchors"}, "etc/pki/ca-trust/source/anchors/ctrlz-zone-ca.pem"},
		{"Arch", "update-ca-trust", []string{"etc/ca-certificates/trust-source/anchors"}, "etc/ca-certificates/trust-source/anchors/ctrlz-zone-ca.crt"},
		{"a family we do not know", "update-ca-trust", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newClBox(t)
			// A real update-ca-certificates or update-ca-trust (a CI runner has one) would be found where a case expects none.
			b.hide("update-ca-certificates", "update-ca-trust")
			if tc.tool != "update-ca-certificates" {
				_ = os.Remove(filepath.Join(b.bin, "update-ca-certificates"))
				b.stubCmd(tc.tool)
			}
			for _, d := range tc.dirs {
				if err := os.MkdirAll(b.path(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			before := b.files()
			out, rc := b.run(code, "install", "--trust-ca")
			if tc.dest == "" {
				if rc == 0 || !strings.Contains(out, "not supported here") {
					t.Fatalf("exit %d, want a refusal saying so:\n%s", rc, out)
				}
				if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
					t.Errorf("a refusal left %v", after)
				}
				return
			}
			if rc != 0 {
				t.Fatalf("exit %d\n%s", rc, out)
			}
			if got := b.read(tc.dest); got != caPEM {
				t.Errorf("the certificate in %s differs", tc.dest)
			}
			if out, rc := b.run("", "uninstall"); rc != 0 {
				t.Fatalf("uninstall %d\n%s", rc, out)
			}
			if b.exists(tc.dest) {
				t.Errorf("%s was left", tc.dest)
			}
		})
	}
}

// O12-r1-6: a directory that existed keeps its mode, and the levels this run creates are all removed again.
func TestClientScriptTouchesNoDirectoryItDidNotCreate(t *testing.T) {
	clNeedOpenSSL(t)
	b := newClBox(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	existing := b.path("usr/local/share/ca-certificates")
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
	for _, d := range []string{"usr", "var/lib/ctrlz-linux", "etc/systemd"} {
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
	b.hide("update-ca-certificates", "update-ca-trust")
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	code := clCode(clCAJSON(t, "", caPEM))
	const dest = "usr/local/share/ca-certificates/ctrlz-zone-ca.crt"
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
	if err := os.MkdirAll(b.path("usr/local/share/ca-certificates"), 0o755); err != nil {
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
	for name, c := range map[string]struct{ status, query, want string }{
		"no DNS over TLS":  {"DNS Servers: " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", "x: " + clPrimary + "\n", "does not show +DNSOverTLS"},
		"a server missing": {"+DNSOverTLS " + clPrimary + "#" + clHost + "\n", "x: " + clPrimary + "\n", "does not list the fallback server"},
		"a stranger":       {"+DNSOverTLS " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", "x: 198.51.100.7\n", "not the address of one of the two nodes"},
		"no answer":        {"+DNSOverTLS " + clPrimary + "#" + clHost + " " + clFallback + "#" + clHost + "\n", "", "a query for a fresh name failed"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			b.set("status.txt", c.status)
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
	for _, name := range []string{"90-ctrlz.conf.ctrlz-new"} {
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
	if got := b.read("etc/systemd/resolved.conf.d/90-ctrlz.conf"); !strings.Contains(got, "DNSOverTLS=yes") {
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
