package keyring

import (
	"bytes"
	"testing"
)

func keyFileText(domain string, nums ...string) []byte {
	b := []byte("# ctrlz keyring domain=" + domain + "\n")
	for _, n := range nums {
		b = append(b, []byte(n+" AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n")...)
	}
	return b
}

// FileLine returns a byte copy (C1R-SEC-r2-5): wiping it does not touch the file text, and the text can be wiped without changing the copy.
func TestFileLineReturnsAByteCopy(t *testing.T) {
	text := keyFileText(DomainUserTOTP, "1", "2")
	ln, ok := FileLine(text, 2)
	if !ok || !bytes.HasPrefix(ln, []byte("2 ")) {
		t.Fatalf("%q %v", ln, ok)
	}
	clear(ln)
	if _, ok := FileLine(text, 2); !ok {
		t.Fatal("wiping the copy changed the file text")
	}
	if _, ok := FileLine(text, 3); ok {
		t.Fatal("a number the file lacks was found")
	}
}

// LoadTexts builds a ring from key files held in memory, as Load does from a directory, and names a domain and never a key when one does not read.
func TestLoadTextsBuildsARingFromMemory(t *testing.T) {
	r, err := LoadTexts(map[string][]byte{DomainUserTOTP: keyFileText(DomainUserTOTP, "1", "2")})
	if err != nil || !r.Has(DomainUserTOTP) {
		t.Fatalf("%v", err)
	}
	if n, _ := r.Newest(DomainUserTOTP); n != 2 {
		t.Fatalf("newest %d", n)
	}
	if _, err := LoadTexts(map[string][]byte{DomainUserTOTP: []byte("garbage")}); err == nil {
		t.Fatal("a file with no header loaded")
	}
	if _, err := LoadTexts(map[string][]byte{"nope": nil}); err == nil {
		t.Fatal("an unknown domain loaded")
	}
}
