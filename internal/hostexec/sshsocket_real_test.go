package hostexec

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// The `Listen=` lines of a socket unit are systemd's to say, so the parser is held to the real systemctl through the real runner, over
// the ssh.socket of an Ubuntu with openssh-server. `systemctl show` answers for a unit that is not running too; it only reads.
// Mutation: a form of the line the parser does not take, or a property name systemd does not know.
func TestSSHSocketAsSystemdShowsIt(t *testing.T) {
	out, err := Runner{}.Run(context.Background(), "systemctl", "show", "ssh.socket", "--property=Listen")
	if err != nil || !strings.Contains(string(out), "(Stream)") {
		t.Skipf("no ssh.socket to read on this machine (%v)", err)
	}
	if ports, seen := hostops.ParseSocketListen(string(out)); !seen || !slices.Contains(ports, 22) {
		t.Fatalf("ports %v (%v) of:\n%s", ports, seen, out)
	}
}
