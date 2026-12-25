package hostcli

import (
	"bytes"
	"strings"
	"testing"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// A note, a refusal and a drift line carry names that others wrote, and root's terminal shows them. Mutation: printing one as it came,
// with which a name could clear the screen or forge a line of this command.
func TestAdoptOutputActsOnNoTerminal(t *testing.T) {
	r := &hostops.AdoptPrepareReport{
		AdoptReport: hostops.AdoptReport{
			Notes:   []string{"a\x1b[2Jb"},
			Refused: []hostops.AdoptRefusal{{Word: "schema_drift", Detail: "x\rrefused\ny\x1b]0;z\u009bq"}},
		},
		Drift: []string{"ctrlz_admin | TABLE ctrlz.\x1b[1A |  | INSERT"},
	}
	var out bytes.Buffer
	printAdoptPrepare(&out, r)
	for _, c := range out.String() {
		if c != '\n' && !unicode.IsPrint(c) {
			t.Errorf("the output holds %U", c)
		}
	}
	// A note, the drift's head, line and hash, one refusal and the last line.
	if n := strings.Count(out.String(), "\n"); n != 6 {
		t.Errorf("%d lines:\n%s", n, out.String())
	}
}
