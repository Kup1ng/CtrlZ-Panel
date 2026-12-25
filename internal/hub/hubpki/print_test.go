package hubpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

// The key of a zone leaf must not be encoded. It fails when ZoneLeaf.Key loses its json:"-".
func TestZoneLeafDoesNotEncodeItsKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ZoneLeaf{Key: k, Names: []string{"z.example.test"}}
	b, err := json.Marshal(leaf)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "leaf", leaf)
	for sink, got := range map[string]string{"json": string(b), "slog": buf.String()} {
		// "D" is the field of an ecdsa.PrivateKey that holds the scalar.
		if strings.Contains(got, `"D":`) {
			t.Errorf("%s wrote the private key: %q", sink, got)
		}
	}
}
