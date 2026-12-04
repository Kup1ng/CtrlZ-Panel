package migrategen

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/identity"
)

// TestClientLabelHashOfTheMigrationIsIdentityClientHash holds the two halves of spec P5 3.3 item 11 together without a database: the SQL helper
// ctrlz.client_label_hash is substr(sha256(prefix || label), 1, 16), and the prefix, as the migration spells it, is the one identity.ClientHash
// puts before the label. TestP5ClientLabelHash in internal/store/catalogtest runs the helper itself against identity.ClientHash on
// Postgres; this one fails first, and on a machine with no container, when the constant in the file is edited.
func TestClientLabelHashOfTheMigrationIsIdentityClientHash(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "migrations", "postgres", "0108_p5_analytics.sql"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)CREATE FUNCTION ctrlz\.client_label_hash.*?pg_catalog\.substr\(pg_catalog\.sha256\('[\\]x([0-9a-f]+)'::pg_catalog\.bytea \|\| pg_catalog\.convert_to\(p_label, 'UTF8'\)\), 1, 16\)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("the helper of 0108 is not of the form substr(sha256(prefix || convert_to(label)), 1, 16)")
	}
	// The prefix of identity.ClientHash, found without reading its source: the hash of a label is the hash of the prefix and the label, so the
	// prefix is what makes the two sides agree. Rebuild the input and compare.
	prefix, err := hex.DecodeString(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(prefix); got != "ctrlz-client-v1\x00" {
		t.Fatalf("the prefix of the SQL helper is %q", got)
	}
	// A label hashed with that prefix, first 16 bytes, is identity.ClientHash: the SQL helper computes exactly this.
	for _, label := range []string{"default", "a", "my-phone", "a1b2c3"} {
		sum := sha256.Sum256(append(append([]byte{}, prefix...), label...))
		want := identity.ClientHash(label)
		if !bytes.Equal(sum[:16], want[:]) {
			t.Errorf("the SQL formula of %q is %x, identity.ClientHash is %x", label, sum[:16], want)
		}
	}
}
