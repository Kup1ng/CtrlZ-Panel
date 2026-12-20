package phone

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var (
	tn   = uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	user = uuid.MustParse("00000000-0000-4000-8000-0000000000c1")
)

type fakeHost struct {
	live    []string
	notes   []map[string]string
	list    string
	taken   string
	noteErr error
}

func (h *fakeHost) Live(_ context.Context, s string) (string, error) {
	h.live = append(h.live, s)
	switch {
	case strings.Contains(s, "'user|'"):
		return h.list, nil
	case strings.Contains(s, "'taken|'"):
		return h.taken, nil
	}
	return "", nil
}
func (h *fakeHost) Note(_ context.Context, f map[string]string) error {
	h.notes = append(h.notes, f)
	return h.noteErr
}

func newHost() *fakeHost {
	return &fakeHost{
		list:  "user|" + user.String() + "|+989121111111\nkept|" + user.String() + "|+989122222222\nkept|" + user.String() + "|+989123333333\n",
		taken: "taken|0\n",
	}
}

func TestMaskShowsNoWholeNumber(t *testing.T) {
	if m := Mask("+989121111111"); m != "+989*******11" || strings.Contains(m, "1111") {
		t.Fatalf("%q", m)
	}
	if Mask("+1") != "+***" {
		t.Fatal("a short number")
	}
}

func TestSettleKeptAndChanged(t *testing.T) {
	var out strings.Builder
	h := newHost()
	if err := Settle(context.Background(), h, tn, strings.NewReader("0\n"), &out); err != nil {
		t.Fatal(err)
	}
	if len(h.notes) != 1 || h.notes[0]["choice"] != "kept" || h.notes[0]["tenant"] != tn.String() {
		t.Fatalf("notes %v", h.notes)
	}
	tx := h.live[len(h.live)-1]
	if strings.Contains(tx, "UPDATE ctrlz.users") || !strings.Contains(tx, "DELETE FROM ctrlz.restore_phones") || !strings.Contains(tx, "DELETE FROM ctrlz.sessions") || !strings.HasSuffix(tx, "COMMIT;\n") {
		t.Fatalf("kept transaction:\n%s", tx)
	}
	if strings.Contains(out.String(), "1111111") || strings.Contains(out.String(), "2222222") {
		t.Fatal("a whole number was printed")
	}

	h = newHost()
	if err := Settle(context.Background(), h, tn, strings.NewReader("2\n"), &out); err != nil {
		t.Fatal(err)
	}
	tx = h.live[len(h.live)-1]
	if h.notes[0]["choice"] != "changed" || !strings.Contains(tx, "phone_e164 = '+989123333333'") {
		t.Fatalf("changed: %v\n%s", h.notes, tx)
	}
	// No number is in the note.
	for _, v := range h.notes[0] {
		if strings.Contains(v, "+98") {
			t.Fatal("a number is in the audit fields")
		}
	}
}

func TestSettleRefusals(t *testing.T) {
	// A number that another account has, a bad answer, a missing answer, a failed note: nothing is changed.
	for name, c := range map[string]struct {
		in    string
		setup func(*fakeHost)
	}{
		"taken":        {"1\n", func(h *fakeHost) { h.taken = "taken|1\n" }},
		"out of range": {"3\n", func(*fakeHost) {}},
		"not a number": {"x\n", func(*fakeHost) {}},
		"no answer":    {"", func(*fakeHost) {}},
		"note fails":   {"1\n", func(h *fakeHost) { h.noteErr = errors.New("down") }},
	} {
		h := newHost()
		c.setup(h)
		if err := Settle(context.Background(), h, tn, strings.NewReader(c.in), &strings.Builder{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
		for _, s := range h.live {
			if strings.HasPrefix(s, "BEGIN;") {
				t.Errorf("%s changed the database", name)
			}
		}
		if name != "note fails" && len(h.notes) != 0 {
			t.Errorf("%s wrote an audit row", name)
		}
	}
	// Nothing to settle.
	h := newHost()
	h.list = ""
	var out strings.Builder
	if err := Settle(context.Background(), h, tn, strings.NewReader(""), &out); err != nil || len(h.notes) != 0 || !strings.Contains(out.String(), "no number") {
		t.Fatalf("empty: %v %q", err, out.String())
	}
	// A row that is no number never reaches a statement.
	h = newHost()
	h.list = "user|" + user.String() + "|+989121111111\nkept|" + user.String() + "|'; DROP TABLE x; --\n"
	if err := Settle(context.Background(), h, tn, strings.NewReader("1\n"), &strings.Builder{}); err == nil {
		t.Fatal("an injection through a row was accepted")
	}
}
