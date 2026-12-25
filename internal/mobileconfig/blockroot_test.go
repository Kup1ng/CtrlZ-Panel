package mobileconfig_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/mobileconfig"
)

func rootDER(t *testing.T, ca bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Ctrl Z Block Page 0a0b0c0d"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: ca, BasicConstraintsValid: true}
	if ca {
		tpl.MaxPathLen = 1
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// The profile holds one root payload, removable, with the identifiers of the account hash, and the same hash gives the same
// identifiers for a new root, so a device replaces the profile instead of adding one (10.3).
func TestBlockRootProfileHasOneRemovableRootPayloadWithStableIdentifiers(t *testing.T) {
	hash := []byte("0123456789abcdef")
	a, err := mobileconfig.BuildBlockRoot(hash, rootDER(t, true))
	if err != nil {
		t.Fatal(err)
	}
	b, err := mobileconfig.BuildBlockRoot(hash, rootDER(t, true))
	if err != nil {
		t.Fatal(err)
	}
	text := string(a.Data)
	if n := strings.Count(text, "com.apple.security.root"); n != 1 {
		t.Fatalf("%d root payloads, want 1", n)
	}
	for _, want := range []string{"Ctrl Z Block Page", "com.ctrlz.block.30313233343536373839616263646566", "com.ctrlz.block.30313233343536373839616263646566.root", "<key>PayloadRemovalDisallowed</key>"} {
		if !strings.Contains(text, want) {
			t.Errorf("the profile lacks %q", want)
		}
	}
	// The identifiers, not the certificate, are what a device matches: only the data differs between two roots.
	if strip(text) != strip(string(b.Data)) {
		t.Errorf("two roots of one account differ beyond the certificate")
	}
	// Mutant: either description of the profile names the block page alone, so a person consents to less than the root is used for.
	if n := strings.Count(text, "your block page, and the page that says a location is down"); n != 2 {
		t.Errorf("%d descriptions name both uses of the root, want 2", n)
	}
	if a.FileName != "ctrlz-block-root.mobileconfig" {
		t.Errorf("file name %q", a.FileName)
	}
	other, _ := mobileconfig.BuildBlockRoot([]byte("fedcba9876543210"), rootDER(t, true))
	if strip(text) == strip(string(other.Data)) {
		t.Errorf("two accounts share identifiers")
	}
}

// strip removes the base64 of the certificate, the one part that differs between two roots of an account.
func strip(s string) string {
	for {
		i := strings.Index(s, "<data>")
		if i < 0 {
			return s
		}
		j := strings.Index(s, "</data>")
		s = s[:i] + s[j+len("</data>"):]
	}
}

func TestBlockRootProfileRefusesWhatIsNotARoot(t *testing.T) {
	hash := []byte("0123456789abcdef")
	for name, c := range map[string]struct {
		hash, der []byte
	}{
		"garbage":       {hash, []byte("not a certificate")},
		"a leaf":        {hash, rootDER(t, false)},
		"a short hash":  {hash[:8], rootDER(t, true)},
		"an empty hash": {nil, rootDER(t, true)},
	} {
		_, err := mobileconfig.BuildBlockRoot(c.hash, c.der)
		if !errors.Is(err, mobileconfig.ErrInput) {
			t.Errorf("%s: %v, want ErrInput", name, err)
		}
	}
}
