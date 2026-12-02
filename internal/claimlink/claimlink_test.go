package claimlink_test

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/claimlink"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

func signer(t *testing.T) *claimlink.Signer {
	t.Helper()
	ring, err := keyring.NewEphemeral(keyring.DomainAuthMAC)
	if err != nil {
		t.Fatal(err)
	}
	s, err := claimlink.New(ring)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A minted value has the grammar, screens under the key line that made it, and survives the upper-case a phone's keyboard adds.
func TestMintedValueScreens(t *testing.T) {
	s := signer(t)
	v, n, err := s.Mint()
	if err != nil {
		t.Fatal(err)
	}
	text := v.Reveal()
	if len(text) != claimlink.Len || !claimlink.Shaped(text) {
		t.Fatalf("a minted value is %d characters of the grammar", claimlink.Len)
	}
	key, canon, ok := s.Screen(strings.ToUpper(text))
	if !ok || key != n || canon != text {
		t.Fatalf("screen = %d %q %v, want %d %q true", key, canon, ok, n, text)
	}
}

// One changed character fails the tag (or the grammar), and the 130 bits of a value of another ring never screen.
func TestForgedValueDoesNotScreen(t *testing.T) {
	s := signer(t)
	v, _, _ := s.Mint()
	text := v.Reveal()
	for i := 0; i < len(text); i++ {
		c := byte('a')
		if text[i] == 'a' {
			c = 'b'
		}
		if _, _, ok := signer(t).Screen(text[:i] + string(c) + text[i+1:]); ok {
			t.Fatalf("a value changed at %d screened", i)
		}
	}
	if _, _, ok := signer(t).Screen(text); ok {
		t.Fatal("a value of another ring screened")
	}
	if claimlink.Shaped(text[:25]) || claimlink.Shaped(text+"a") || claimlink.Shaped(strings.Repeat("1", 26)) {
		t.Fatal("a value off the grammar is shaped")
	}
}
