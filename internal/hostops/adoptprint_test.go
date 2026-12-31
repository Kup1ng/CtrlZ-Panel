package hostops

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A refusal can carry words of a file in a container's volume, and both `adopt status` on root's terminal and the job in the journal
// write it. An escape sequence in it must not erase or forge the lines around it. Mutation: either of the two writing the detail as
// it is.
func TestAdoptOutputHoldsNoControlCharacters(t *testing.T) {
	const hostile = "ROW POLICY \x1b[2K\x1b[1A\x07 open"
	h := newWindowRig(t)
	h.start()
	// The volume changed after `start` had passed its checks, so the job is the first to read it.
	h.out["ch-access"] = hostile + "\n"
	var journal bytes.Buffer
	h.wenv.Out = &journal
	if err, _ := h.job(0); err != nil {
		t.Fatal(err)
	}
	s, err := ReadAdoptStatus(context.Background(), h.wenv)
	if err != nil || len(s.Refused) != 1 || !strings.Contains(s.Refused[0].Detail, hostile) {
		t.Fatalf("status: %+v, %v", s.Refused, err)
	}
	var status bytes.Buffer
	s.Print(&status, "ctrlz")
	for name, out := range map[string]string{"status": status.String(), "journal": journal.String()} {
		if strings.ContainsAny(out, "\x1b\r\x07") {
			t.Errorf("%s holds a control character: %q", name, out)
		}
		if !strings.Contains(out, "ROW POLICY ?[2K") {
			t.Errorf("%s does not show the refusal: %q", name, out)
		}
	}
}
