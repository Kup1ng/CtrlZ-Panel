package backup

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

type accountRun struct {
	out  string
	err  error
	line string
}

func (r *accountRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.line = name + " " + strings.Join(args, " ")
	return []byte(r.out), r.err
}

func (r *accountRun) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// The account is the verb pull-account of the release's host-backup.sh, and only a real group id is believed.
//
// Mutation: another verb or script, or taking an empty, zero or negative answer for a group (the repository would go to root's group
// or to nobody and `backup init` would still succeed).
func TestPullAccountRunsTheVerbAndWantsAGroup(t *testing.T) {
	r := &accountRun{out: "997\n"}
	gid, err := PullAccount(context.Background(), r, "")
	if err != nil || gid != 997 {
		t.Fatalf("gid %d, %v", gid, err)
	}
	if r.line != "sh "+DefaultBackupScript+" pull-account" {
		t.Fatalf("ran %q", r.line)
	}
	for _, out := range []string{"", "0\n", "-1\n", "ctrlz-pull\n", "997 998\n"} {
		if _, err := PullAccount(context.Background(), &accountRun{out: out}, "/x.sh"); err == nil {
			t.Errorf("%q was taken for a group id", out)
		}
	}
	if _, err := PullAccount(context.Background(), &accountRun{out: "997\n", err: errors.New("no")}, "/x.sh"); err == nil {
		t.Error("a verb that failed was believed")
	}
}

// A restore asks with the verb that changes nothing, and believes its answer no more than the other's.
//
// Only exit 3 of pull-gid says that there is no account. Mutation: another failure is taken for it, and `backup init` then runs pull-account on
// an account that is there; or exit 3 is not, and a new server never gets one.
func TestPullGroupSaysThatThereIsNoAccount(t *testing.T) {
	for code, want := range map[int]bool{3: true, 1: false, 2: false} {
		r := &accountRun{err: &hostops.ExitError{Name: "sh", Code: code}}
		if _, err := PullGroup(context.Background(), r, "/x.sh"); err == nil || errors.Is(err, ErrNoPullAccount) != want {
			t.Errorf("exit %d: %v", code, err)
		}
	}
}

// Mutation: PullGroup running pull-account, which gives a disabled account its shell back.
func TestPullGroupRunsTheVerbThatOnlyLooks(t *testing.T) {
	r := &accountRun{out: "997\n"}
	gid, err := PullGroup(context.Background(), r, "/x.sh")
	if err != nil || gid != 997 || r.line != "sh /x.sh pull-gid" {
		t.Fatalf("gid %d, %v, ran %q", gid, err, r.line)
	}
	for _, out := range []string{"", "0\n"} {
		if _, err := PullGroup(context.Background(), &accountRun{out: out}, "/x.sh"); err == nil {
			t.Errorf("%q was taken for a group id", out)
		}
	}
}

// Three files name the same places: the gate writes the ack, the host reads it, and the script that makes the account makes the home
// and the one directory the account owns.
//
// Mutation: moving one of them alone, so that an acknowledgement is written where nothing reads it, or cannot be written at all.
func TestThePullAccountPlacesAgree(t *testing.T) {
	if want := "ack=${CTRLZ_PULL_ACK:-" + DefaultPaths().PullAck + "}"; !strings.Contains(string(PullGateScript()), want) {
		t.Errorf("the gate does not write %s", DefaultPaths().PullAck)
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "host-backup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(b), "\r\n", "\n")
	state := strings.TrimPrefix(path.Dir(DefaultPullAck), DefaultPullHome)
	for _, want := range []string{
		// The verb a restore runs looks up the group of the same name.
		"\n    acct=ctrlz-pull\n",
		"entry=$(getent group ctrlz-pull)",
		"\n    home=" + DefaultPullHome + "\n",
		"install -d -o root -g root -m 0755 \"$home\"\n",
		"install -d -o \"$acct\" -g \"$acct\" -m 0755 \"$home" + state + "\"\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("host-backup.sh does not hold %q", want)
		}
	}
}
