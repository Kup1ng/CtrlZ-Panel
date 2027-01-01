package hubblock

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// block_root_key must not print: not by the Authority, and not by a value that holds one in a field of its own. It fails
// when Authority.secret goes back to a []byte.
func TestAuthorityDoesNotPrintItsSecret(t *testing.T) {
	a, err := New(bytes.Repeat([]byte("CANARY!-"), 4))
	if err != nil {
		t.Fatal(err)
	}
	held := struct{ a Authority }{*a}
	// The key under the ways fmt writes a byte slice: text, spaced characters, decimal, hex, Go syntax and octal.
	leaks := []string{"CANARY", "C A N A R Y", "67 65 78 65 82 89", "43414e415259", "43414E415259", "0x43, 0x41", "103 101 116 101"}
	clean := func(sink, got string) {
		t.Helper()
		for _, leak := range leaks {
			if strings.Contains(got, leak) {
				t.Errorf("%s printed the key: %q", sink, got)
				return
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%o", "%t"} {
		for name, v := range map[string]any{"authority": *a, "pointer": a, "held": held} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewJSONHandler(&buf, nil), slog.NewTextHandler(&buf, nil)} {
		slog.New(h).Info("x", "authority", a, "held", held)
	}
	clean("slog", buf.String())
}

// An intermediate's key must not be encoded. It fails when Intermediate.Key loses its json:"-".
func TestIntermediateDoesNotEncodeItsKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	im := Intermediate{DER: []byte{1}, Key: k}
	b, err := json.Marshal(im)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "intermediate", im)
	for sink, got := range map[string]string{"json": string(b), "slog": buf.String()} {
		// "D" is the field of an ecdsa.PrivateKey that holds the scalar.
		if strings.Contains(got, `"D":`) {
			t.Errorf("%s wrote the private key: %q", sink, got)
		}
	}
}
