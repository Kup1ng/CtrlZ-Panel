package setup

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
)

// The setup codes of linux.go fed to the script that reads them (p6-ops 9.9). The reader is scripts/client/ctrlz-linux.sh itself, every
// function and global of it up to the line that reads the command, so a change to the script's format or checks fails this test until the
// generator meets it, and a new helper of the script needs no change here. The CA is the hub's own (hubpki.IssueZoneCA), and check_ca is
// run as --trust-ca runs it, with the real openssl.

// linuxScriptMain is the first line of the script's command handling: all above it only defines functions, globals and the cleanup trap.
const linuxScriptMain = `[ "$#" -ge 1 ] || usage`

// linuxScriptLibrary returns the script without its command handling.
func linuxScriptLibrary(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../scripts/client/ctrlz-linux.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")
	head, _, ok := strings.Cut(src, "\n"+linuxScriptMain+"\n")
	if !ok {
		t.Fatalf("the script has no line %q: this test must follow it", linuxScriptMain)
	}
	return head + "\n"
}

// linuxReader is a program that reads a code from standard input with the script's own functions and prints what they made of it.
type linuxReader struct {
	sh, file, tmp string
}

func newLinuxReader(t *testing.T) linuxReader {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		// CI is Linux and must run this; only a developer's Windows without Git's sh may skip.
		if runtime.GOOS != "windows" {
			t.Fatal("no sh on PATH")
		}
		t.Skip("no sh on PATH")
	}
	var b strings.Builder
	b.WriteString(linuxScriptLibrary(t))
	b.WriteString(`read_code
DOC=$(decode_code "$CODE") || die "decode_code refused"
pc=0
parse_code || pc=$?
[ "$pc" = 0 ] || die "parse_code refused: $pc"
printf '%s\n' "host=$V_HOST" "primary=$V_PRIMARY" "fallback=$V_FALLBACK" "doh=$V_DOH" "prev=$V_PREV" "zone=$V_ZONE" "ca=$V_CA"
if [ -n "$V_CA" ]; then
  TRUST_CA=1
  check_ca
  printf '%s\n' "fpr=$CA_FPR"
fi
`)
	dir := t.TempDir()
	r := linuxReader{sh: sh, file: filepath.Join(dir, "read.sh"), tmp: dir}
	if err := os.WriteFile(r.file, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

// read runs the reader on a code. The code goes on standard input, as the script takes it, never as an argument.
func (r linuxReader) read(code string) (map[string]string, string, error) {
	// The name the process lint (internal/lint, execFromVariable) reads: the host shell newLinuxReader found, never another program.
	sh := r.sh
	cmd := exec.Command(sh, filepath.ToSlash(r.file))
	cmd.Stdin = strings.NewReader(code)
	// The prefix keeps every path of the script inside the scratch directory; nothing here writes one, and no root is asked for.
	cmd.Env = append(os.Environ(), "TMPDIR="+filepath.ToSlash(r.tmp), "CTRLZ_LINUX_ROOT="+filepath.ToSlash(r.tmp))
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	got := map[string]string{}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "="); ok {
			got[k] = v
		}
	}
	return got, stderr.String(), err
}

// hubZoneCA is a zone CA as the hub issues it for the zones, with its PEM in the form ResolverFor gives the view.
func hubZoneCA(t *testing.T, zones ...string) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := hubpki.IssueZoneCA(key, zones, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.CertDER()})), ca.CertDER()
}

// fingerprint is the SHA-256 of a certificate as openssl prints it.
func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// Every code the panel makes is read by the script as the values of the view. Catches: a code the script refuses (a character outside its set,
// an unknown key, a second line, base64 it cannot decode), a value it reads otherwise (an IPv6 spelling, the token, the prev zone), and a CA
// that --trust-ca would not take for the zones of that very code.
func TestLinuxSetupCodesAreReadByTheScript(t *testing.T) {
	const zone, prev = "dns.example.ir", "dns.old-example.ir"
	// The longest names a host allows: 253 characters with the 26 of the id, its "-", a client of 36 and the dot.
	longZone := "dns." + strings.Repeat(strings.Repeat("a", 30)+".", 5) + "example.ir"
	longPrev := "dns." + strings.Repeat(strings.Repeat("b", 30)+".", 5) + "example.ir"
	r := newLinuxReader(t)
	if _, err := exec.LookPath("openssl"); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal("no openssl on PATH")
		}
		t.Skip("no openssl on PATH")
	}
	for _, c := range []struct {
		name, zone, prev, client, primary, fallback string
		ca                                          bool
	}{
		{name: "public certificate, no zone CA", zone: zone, primary: "192.0.2.1", fallback: "192.0.2.2"},
		{name: "private CA", zone: zone, primary: "192.0.2.1", fallback: "192.0.2.2", ca: true},
		{name: "private CA with a client", zone: zone, client: "kids-tablet", primary: "192.0.2.1", fallback: "192.0.2.2", ca: true},
		{name: "previous zone", zone: zone, prev: prev, primary: "192.0.2.1", fallback: "192.0.2.2", ca: true},
		{name: "IPv6 pair", zone: zone, primary: "2001:db8::10", fallback: "2001:db8::1:0:0:1", ca: true},
		{name: "one address of each family", zone: zone, client: "a", primary: "2001:db8:0:1:1:1:1:1", fallback: "192.0.2.2"},
		{name: "long names", zone: longZone, prev: longPrev, client: strings.Repeat("c", 36), primary: "2001:db8:1111:2222:3333:4444:5555:6666", fallback: "2001:db8:1111:2222:3333:4444:5555:7777", ca: true},
	} {
		in := Input{ResolverID: tRID, DoHToken: tToken, Client: c.client, Zone: c.zone, PrevZone: c.prev,
			Primary: netip.MustParseAddr(c.primary), Fallback: netip.MustParseAddr(c.fallback)}
		var der []byte
		if c.ca {
			zones := []string{c.zone}
			if c.prev != "" {
				zones = append(zones, c.prev)
			}
			in.ZoneCAPEM, der = hubZoneCA(t, zones...)
		}
		v, err := View(in)
		if err != nil || !v.Ready {
			t.Fatalf("%s: view: ready=%v err=%v", c.name, v.Ready, err)
		}
		for _, g := range []struct {
			id   string
			run  func(ResolverView) (string, error)
			path string
		}{{"linux-dot", LinuxDoTCode, ""}, {"linux-doh", LinuxDoHCode, "/" + tToken}} {
			t.Run(c.name+"/"+g.id, func(t *testing.T) {
				code, err := g.run(v)
				if err != nil {
					t.Fatal(err)
				}
				// The prompt of a terminal cuts a line at 4095 characters, and the script reads the code from that prompt.
				if len(code) > 4095 {
					t.Errorf("the code is %d characters, more than a terminal takes in one line", len(code))
				}
				got, stderr, err := r.read(code)
				if err != nil {
					t.Fatalf("the script refused the code: %v: %s", err, stderr)
				}
				want := map[string]string{
					"host": v.Host, "primary": c.primary, "fallback": c.fallback, "doh": g.path, "prev": c.prev, "zone": c.zone,
					"ca": strings.ReplaceAll(in.ZoneCAPEM, "\n", `\n`),
				}
				if c.ca {
					want["fpr"] = fingerprint(der)
				}
				for k, w := range want {
					if got[k] != w {
						t.Errorf("the script read %s as %q, want %q", k, got[k], w)
					}
				}
			})
		}
	}
}

// The reader is the script's and it refuses: without this a harness that accepted everything would pass the test above. The second half is why
// the code carries prev_zone at all: a CA of two zones is not taken by a code that names one.
func TestLinuxSetupCodeReaderRefuses(t *testing.T) {
	r := newLinuxReader(t)
	caPEM, _ := hubZoneCA(t, "dns.example.ir", "dns.old-example.ir")
	v, err := View(Input{ResolverID: tRID, DoHToken: tToken, Zone: "dns.example.ir", ZoneCAPEM: caPEM,
		Primary: netip.MustParseAddr("192.0.2.1"), Fallback: netip.MustParseAddr("192.0.2.2")})
	if err != nil || !v.Ready {
		t.Fatal(err)
	}
	code, err := LinuxDoTCode(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := r.read(code); err == nil || !strings.Contains(stderr, "does not permit exactly the zone") {
		if _, lookErr := exec.LookPath("openssl"); lookErr == nil {
			t.Errorf("a CA of two zones with no prev_zone was taken (err %v): %s", err, stderr)
		}
	}
	bad := strings.Replace(decodeLinuxCode(t, code), `"v":1,`, `"v":1,"extra":"x",`, 1)
	if _, _, err := r.read(base64Code(bad)); err == nil {
		t.Error("the reader took a code with a key the script does not know")
	}
}
