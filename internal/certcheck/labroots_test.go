package certcheck_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// What a lab build does with the root file it is named: every certificate in it joins the pool, and a missing or broken file
// adds nothing. (That only a lab build reads the variable is TestReleaseBuildIgnoresTheLabRootsFile's, and the three
// lines in lab.go that read it are what the lab job exercises.)
func TestAddRootsFileJoinsTheRootsOfTheFileAndNothingElse(t *testing.T) {
	c := newCA(t)
	dir := t.TempDir()
	good := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	want := x509.NewCertPool()
	want.AddCert(c.root)
	got := x509.NewCertPool()
	certcheck.AddRootsFile(got, good)
	if !got.Equal(want) {
		t.Fatal("the root of the file did not join the pool")
	}
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", filepath.Join(dir, "missing.pem"), bad} {
		p := x509.NewCertPool()
		certcheck.AddRootsFile(p, path)
		if !p.Equal(x509.NewCertPool()) {
			t.Fatalf("%q added a root", path)
		}
	}
}
