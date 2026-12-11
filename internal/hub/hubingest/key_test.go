package hubingest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestSpoolKeyIsReadFromPKCS8AndAnEmptyFileIsNoKey(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSpoolKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil || !bytes.Equal(got, k.Bytes()) {
		t.Fatalf("%v", err)
	}
	if got, err := ParseSpoolKey([]byte("\n")); got != nil || err != nil {
		t.Fatalf("an empty file: %v %v", got, err)
	}
	for _, bad := range [][]byte{[]byte("nope"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2}})} {
		if _, err := ParseSpoolKey(bad); err == nil {
			t.Error("a bad key was read")
		}
	}
}
