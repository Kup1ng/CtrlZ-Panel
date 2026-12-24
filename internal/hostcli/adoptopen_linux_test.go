package hostcli

import (
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// An open adopt run stops, through the real command line, the condition of ctrlz-panel.service and a command that asks for a closed
// restore, with exit 30 and the word adopt_open (6.4). Mutation: CheckRestore reading restore.json alone lets both through.
func TestAdoptRunRefusesTheCommandsThatAskForAClosedRestore(t *testing.T) {
	rb := newRootBox(t)
	file := rb.rotation(trust.RotateInput{})
	adopt := hostlock.AdoptPath(rb.restore)
	if err := os.WriteFile(adopt, []byte(`{"run":"r1","started_at":"2026-12-01T10:00:00Z","result":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"restore-closed"}, {"root", "install", "--yes", file}} {
		if got := rb.run(true, args...); got != ExitRestore || !strings.Contains(rb.stderr.String(), "adopt_open") {
			t.Errorf("%s: exit %d, %q", args[0], got, rb.stderr.String())
		}
	}
	if rb.installedVersion() != 1 || len(rb.recreated) != 0 {
		t.Error("a refused command changed the host")
	}
	if err := os.WriteFile(adopt, []byte(`{"result":"reverted","finished_at":"2026-12-01T11:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := rb.run(false, "restore-closed"); got != ExitOK {
		t.Errorf("a finished run: exit %d, %q", got, rb.stderr.String())
	}
}
