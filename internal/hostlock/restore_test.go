package hostlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreOpenStates(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		path string
		open bool
	}{
		{"no file", filepath.Join(dir, "absent.json"), false},
		{"finished", write("a.json", `{"finished_at":"2026-12-01T10:00:00Z"}`), false},
		{"started, never finished", write("b.json", `{"started_at":"2026-12-01T09:00:00Z"}`), true},
		{"finished_at null", write("c.json", `{"finished_at":null}`), true},
		{"finished_at empty", write("d.json", `{"finished_at":""}`), true},
		{"half-written file", write("e.json", `{"finished_at":"2026`), true},
		{"empty file", write("f.json", ``), true},
		{"not an object", write("g.json", `[]`), true},
		{"finished_at false", write("i.json", `{"finished_at":false}`), true},
		{"finished_at zero", write("j.json", `{"finished_at":0}`), true},
		{"finished_at object", write("k.json", `{"finished_at":{}}`), true},
		{"finished_at blank", write("l.json", `{"finished_at":"  "}`), true},
		{"finished_at pending", write("m.json", `{"finished_at":"pending"}`), true},
		{"finished_at false string", write("n.json", `{"finished_at":"false"}`), true},
		{"finished_at not a time", write("o.json", `{"finished_at":"2026-12-01"}`), true},
		{"finished_at with fraction", write("p.json", `{"finished_at":"2026-12-01T10:00:00.123456789+03:30"}`), false},
	}
	for _, c := range cases {
		got, err := RestoreOpen(c.path)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if got != c.open {
			t.Errorf("%s: open = %v, want %v", c.name, got, c.open)
		}
		if err := CheckRestore(c.path); (err != nil) != c.open || (err != nil && !errors.Is(err, ErrRestoreOpen)) {
			t.Errorf("%s: CheckRestore = %v", c.name, err)
		}
	}
	big := write("h.json", `{"finished_at":"x"}`+strings.Repeat(" ", maxRestoreFile))
	if err := CheckRestore(big); !errors.Is(err, ErrRestoreOpen) {
		t.Errorf("a file over its limit must not read as closed: %v", err)
	}
}

func TestSanitizeKeepsPrintableAsciiAndOneLine(t *testing.T) {
	if got := Sanitize("ctrlz root install\x1b[31m\nsecond line"); got != "ctrlz root install?[31m" {
		t.Errorf("got %q", got)
	}
	if got := Sanitize(strings.Repeat("a", 500)); len(got) != maxHolder {
		t.Errorf("length %d", len(got))
	}
	if got := Sanitize("caf\xc3\xa9"); got != "caf??" {
		t.Errorf("got %q", got)
	}
}
