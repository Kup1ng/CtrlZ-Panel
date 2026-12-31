package lint_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The Linux lines of the certificate guide (packages/ui/src/docs/CertGuideScreen.tsx) on a real NSS database in a temporary home:
// add a root, add the root that replaces it (another key, so another subject) and remove it. blockrootguide_test.go and the vitest
// file hold the text; only certutil says what the database then trusts. It needs certutil (libnss3-tools): without it the test is
// skipped, except where CTRLZ_REQUIRE_CERTUTIL is set.
//
// Mutations: the delete gone from the add line (the second add is refused or the old root stays); the add and the removal naming
// different entries.
func TestTheGuidesCertutilLinesReplaceAndRemoveTheRoot(t *testing.T) {
	_, err := exec.LookPath("certutil")
	// Windows has a certutil of its own, which is another program.
	if err != nil || runtime.GOOS != "linux" {
		if os.Getenv("CTRLZ_REQUIRE_CERTUTIL") != "" {
			t.Fatal("no NSS certutil, and CTRLZ_REQUIRE_CERTUTIL asks for one")
		}
		t.Skip("no NSS certutil")
	}
	screen, err := os.ReadFile(filepath.Join(repoRoot(t), "packages", "ui", "src", "docs", "CertGuideScreen.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	db := regexp.MustCompile("const NSS_DB = '([^']+)';").FindSubmatch(screen)
	if db == nil {
		t.Fatal("NSS_DB is not found in the guide")
	}
	line := func(pattern string) string {
		m := regexp.MustCompile(pattern).FindSubmatch(screen)
		if m == nil {
			t.Fatalf("no command matches %s in the guide", pattern)
		}
		// The template literal of the screen: the constant is put in, and nothing else in it is an expression or an escape.
		return strings.ReplaceAll(string(m[1]), "$"+"{NSS_DB}", string(db[1]))
	}
	add := line("\"sudo dnf install nss-tools\", `([^`]+)`\\]")
	remove := line("remove: \\[`([^`]+)`\\]")

	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".pki", "nssdb"), 0o700); err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	run := func(line string) ([]byte, error) {
		cmd := exec.Command(sh, "-c", line)
		cmd.Dir = home
		cmd.Env = append(os.Environ(), "HOME="+home)
		return cmd.CombinedOutput()
	}
	if out, err := run(`certutil -d "sql:$HOME/.pki/nssdb" -N --empty-password`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	root := func(subject string) string {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: subject}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	held := func() string {
		out, err := run(`certutil -d "sql:$HOME/.pki/nssdb" -L -n ctrlz-block -a`)
		if err != nil {
			return ""
		}
		return strings.ReplaceAll(string(out), "\r", "")
	}
	for _, subject := range []string{"Ctrl Z Block Page 00000001", "Ctrl Z Block Page 00000002"} {
		want := root(subject)
		if err := os.WriteFile(filepath.Join(home, "ctrlz-block-root.pem"), []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := run(add); err != nil {
			t.Fatalf("adding %s: %v\n%s", subject, err, out)
		}
		if got := held(); got != want {
			t.Fatalf("after adding %s the database holds, under the guide's name:\n%s", subject, got)
		}
	}
	if out, err := run(remove); err != nil {
		t.Fatalf("removing: %v\n%s", err, out)
	}
	if got := held(); got != "" {
		t.Errorf("a root is still there after the removal:\n%s", got)
	}
}
