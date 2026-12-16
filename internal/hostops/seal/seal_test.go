package seal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"filippo.io/age"
)

// pair makes the two hybrid identities of 9.3 and a recipients.txt that names both public halves.
func pair(t *testing.T) (a, b *age.HybridIdentity, recipients []byte) {
	t.Helper()
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err = age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	text := "# the two keys of the owner\n" + a.Recipient().String() + "\n" + b.Recipient().String() + "\n"
	return a, b, []byte(text)
}

func sealed(t *testing.T, plain []byte, rc *Recipients) ([]byte, Result) {
	t.Helper()
	var out bytes.Buffer
	res, err := Seal(&out, bytes.NewReader(plain), rc)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), res
}

// Either identity opens an object, the measures are of the bytes that were really written, and the plain hash is the one a
// WAL line carries (9.4).
func TestSealOpensWithEitherIdentity(t *testing.T) {
	a, b, text := pair(t)
	rc, err := ParseRecipients(text)
	if err != nil {
		t.Fatal(err)
	}
	if rc.Len() != 2 {
		t.Fatalf("recipients: %d", rc.Len())
	}
	plain := make([]byte, 300_000)
	if _, err := rand.Read(plain[:1000]); err != nil { // compressible tail, incompressible head
		t.Fatal(err)
	}
	obj, res := sealed(t, plain, rc)
	sum := sha256.Sum256(plain)
	if res.PlainSHA256 != hex.EncodeToString(sum[:]) || res.PlainSize != int64(len(plain)) {
		t.Fatalf("plain measures: %+v", res)
	}
	osum := sha256.Sum256(obj)
	if res.CipherSHA256 != hex.EncodeToString(osum[:]) || res.CipherSize != int64(len(obj)) {
		t.Fatalf("cipher measures: %+v", res)
	}
	for name, id := range map[string]age.Identity{"first": a, "second": b} {
		var got bytes.Buffer
		r2, err := Open(&got, bytes.NewReader(obj), []age.Identity{id}, 1<<20)
		if err != nil {
			t.Fatalf("%s identity: %v", name, err)
		}
		if !bytes.Equal(got.Bytes(), plain) {
			t.Fatalf("%s identity: plain differs", name)
		}
		if r2.CipherSHA256 != res.CipherSHA256 || r2.PlainSHA256 != res.PlainSHA256 {
			t.Fatalf("%s identity: Open measured %+v, Seal %+v", name, r2, res)
		}
	}
}

// An object that is wrong in any way is an error and never a short or altered success: another key, a cut, a flipped byte,
// bytes after the end, and more plain bytes than the caller allows.
func TestOpenRefusesWhatIsNotTheObject(t *testing.T) {
	a, _, text := pair(t)
	rc, _ := ParseRecipients(text)
	plain := bytes.Repeat([]byte("ctrlz backup object "), 20_000)
	obj, _ := sealed(t, plain, rc)
	stranger, _ := age.GenerateHybridIdentity()
	flipped := append([]byte(nil), obj...)
	flipped[len(flipped)/2] ^= 0x01
	cases := map[string]struct {
		obj []byte
		id  age.Identity
		max int64
	}{
		"another identity": {obj, stranger, 1 << 20},
		"cut":              {obj[:len(obj)-10], a, 1 << 20},
		"cut at a chunk":   {obj[:len(obj)/2], a, 1 << 20},
		"flipped byte":     {flipped, a, 1 << 20},
		"trailing bytes":   {append(append([]byte(nil), obj...), 0, 1, 2), a, 1 << 20},
		"over the limit":   {obj, a, int64(len(plain)) - 1},
		"no ciphertext":    {nil, a, 1 << 20},
	}
	for name, c := range cases {
		var got bytes.Buffer
		if _, err := Open(&got, bytes.NewReader(c.obj), []age.Identity{c.id}, c.max); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

// The server holds no identity (9.3): a recipients.txt with a secret key in it, with nothing in it, with a plugin recipient
// or with too many recipients writes nothing.
func TestRecipientsRefusals(t *testing.T) {
	a, _, text := pair(t)
	secret := string(text) + "AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"
	var many strings.Builder
	for i := 0; i < MaxRecipients+1; i++ {
		id, _ := age.GenerateX25519Identity()
		many.WriteString(id.Recipient().String() + "\n")
	}
	for name, in := range map[string]string{
		"a secret key":   secret,
		"empty":          "# nothing\n\n",
		"plugin":         "age1plugin1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n",
		"too many":       many.String(),
		"not a key":      "hello\n",
		"identity alone": a.String() + "\n",
	} {
		if _, err := ParseRecipients([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The refusal does not repeat the secret.
	_, err := ParseRecipients([]byte(secret))
	if err == nil || strings.Contains(err.Error(), "QQQQQQ") {
		t.Fatalf("error repeats the key or is nil: %v", err)
	}
	if _, err := Seal(&bytes.Buffer{}, strings.NewReader("x"), nil); err != ErrNoRecipient {
		t.Fatalf("seal without recipients: %v", err)
	}
}

// A changed file is a changed hash, and a comment alone changes it: the chain names the file's bytes, not its meaning (9.4).
func TestRecipientsHashIsOfTheFile(t *testing.T) {
	_, _, text := pair(t)
	r1, _ := ParseRecipients(text)
	r2, _ := ParseRecipients(append([]byte("# c\n"), text...))
	sum := sha256.Sum256(text)
	if r1.Hash != hex.EncodeToString(sum[:]) || r1.Hash == r2.Hash {
		t.Fatalf("hash: %s %s", r1.Hash, r2.Hash)
	}
	if len(Fingerprint(r1.Hash)) != 16 {
		t.Fatal("fingerprint length")
	}
}
