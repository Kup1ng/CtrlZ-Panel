package catalog

import (
	"fmt"
	"strings"
	"testing"
)

// Printing a Signer must not print its key. It fails when the field goes back to an ed25519.PrivateKey, which is a byte
// slice and prints as numbers on %v.
func TestSignerDoesNotPrintItsKey(t *testing.T) {
	s, err := ParseSigner([]byte(privPrefix + "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%c"} {
		for name, v := range map[string]any{"signer": s, "value": *s, "holder": struct{ s *Signer }{s}} {
			// The seed is 32 bytes of 7.
			got := fmt.Sprintf(verb, v)
			for _, leak := range []string{"7 7 7 7", "0x7, 0x7", "07070707", "\a\a\a\a", `\a\a\a\a`} {
				if strings.Contains(got, leak) {
					t.Errorf("%s of %s printed the key: %q", verb, name, got)
				}
			}
		}
	}
}
