package claimlink_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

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

// A press ticket is bound to the link, the source and the time: it ages as the clock moves, and another link, another source, a
// changed character or the future never check.
func TestPressTicketBindsLinkSourceAndTime(t *testing.T) {
	s := signer(t)
	v, _, _ := s.Mint()
	w, _, _ := s.Mint()
	a, b := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.8")
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	tk := s.PressTicket(v.Reveal(), a, t0)
	if age, ok := s.PressTicketAge(tk, v.Reveal(), a, t0.Add(2*time.Second)); !ok || age != 2*time.Second {
		t.Fatalf("a ticket 2 s old: %v %v", age, ok)
	}
	if _, ok := s.PressTicketAge(strings.ToUpper(tk), v.Reveal(), netip.MustParseAddr("::ffff:198.51.100.7"), t0); !ok {
		t.Error("the spelling and the mapped form of the same source")
	}
	for name, fn := range map[string]func() bool{
		"another link":   func() bool { _, ok := s.PressTicketAge(tk, w.Reveal(), a, t0.Add(time.Second)); return ok },
		"another source": func() bool { _, ok := s.PressTicketAge(tk, v.Reveal(), b, t0.Add(time.Second)); return ok },
		"the future":     func() bool { _, ok := s.PressTicketAge(tk, v.Reveal(), a, t0.Add(-time.Second)); return ok },
		"a changed char": func() bool {
			bad := []byte(tk)
			bad[len(bad)-1] ^= 1
			_, ok := s.PressTicketAge(string(bad), v.Reveal(), a, t0.Add(time.Second))
			return ok
		},
		"empty":                    func() bool { _, ok := s.PressTicketAge("", v.Reveal(), a, t0); return ok },
		"a link value as a ticket": func() bool { _, ok := s.PressTicketAge(v.Reveal(), v.Reveal(), a, t0); return ok },
	} {
		if fn() {
			t.Errorf("%s: the ticket checked", name)
		}
	}
	other := signer(t)
	if _, ok := other.PressTicketAge(tk, v.Reveal(), a, t0.Add(time.Second)); ok {
		t.Error("a ticket of another ring checked")
	}
}
