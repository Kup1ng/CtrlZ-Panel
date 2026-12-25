package analytics

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// storedName is the text the hub stores for a name of these labels (hubingest judge.go).
func storedName(t *testing.T, labels ...[]byte) string {
	t.Helper()
	var w []byte
	for _, l := range labels {
		w = append(append(w, byte(len(l))), l...)
	}
	n, err := names.FromCanonicalWire(append(w, 0))
	if err != nil {
		t.Fatal(err)
	}
	return n.String()
}

// Every name the hub can store has to be one the reader can be asked for: a page, an export and the live view show it, and a
// search or a domain chip is made from what is shown (T-405, names with every byte).
//
// Mutations it catches: the search or the domain filter bounded at the DNS's 253 characters (a long escaped name is shown and
// refused with 400); reName without the backslash (every escaped name is refused).
func TestEveryStoredNameCanBeSearchedAndFiltered(t *testing.T) {
	var shown []string
	for b := 0; b < 256; b++ {
		shown = append(shown, storedName(t, []byte{'a', byte(b), 'z'}, []byte("example")))
	}
	// The longest a name can get: 255 wire octets and every byte of every label escaped.
	longest := storedName(t, make([]byte, 63), make([]byte, 63), make([]byte, 63), make([]byte, 61))
	if len(longest) != 1003 {
		t.Fatalf("the longest stored name is %d characters, want 1003: the bound of the filters is chosen from it", len(longest))
	}
	shown = append(shown, longest, storedName(t, []byte(strings.Repeat(".", 63))), storedName(t))
	for _, name := range shown {
		for _, q := range []string{name, `"` + name + `"`, "." + name} {
			if len(q) > maxNameText {
				continue
			}
			if _, _, err := searchOf(q); err != nil {
				t.Errorf("the search refuses %d characters made from a stored name: %.60q", len(q), q)
			}
		}
		if err := (Filters{Domain: name}).Validate(); err != nil {
			t.Errorf("the domain filter refuses a stored name of %d characters: %.60q", len(name), name)
		}
	}
	if kind, text, err := searchOf(`"` + longest + `"`); err != nil || kind != searchExact || text != longest {
		t.Errorf("the exact search of the longest name: kind=%d err=%v", kind, err)
	}
	long := strings.Repeat("a", maxNameText+1)
	if _, _, err := searchOf(long); err == nil {
		t.Error("a search longer than a name can be is taken")
	}
	if err := (Filters{Domain: long}).Validate(); err == nil {
		t.Error("a domain filter longer than a name can be is taken")
	}
}
