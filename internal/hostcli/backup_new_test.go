package hostcli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The two forms of `backup init` do not mix: --new takes the recipients that are on the server, --no-chain has no old chain to name, and the
// flags of --new say nothing without it. Each mix is a usage error before any lock or file is touched.
func TestBackupInitNewFlags(t *testing.T) {
	for _, args := range [][]string{
		{"backup", "init", "--new"},
		{"backup", "init", "--new", "--verify-key", "k", "--recipients", "r"},
		{"backup", "init", "--new", "--no-chain", "--verify-key", "k"},
		{"backup", "init", "--new", "--no-chain", "--last", "1:" + strings.Repeat("a", 64)},
		{"backup", "init", "--new", "--no-chain", "--repo", "d"},
		{"backup", "init", "--no-chain"},
		{"backup", "init", "--recipients", "r", "--verify-key", "k"},
		{"backup", "init", "--recipients", "r", "--last", "1:x"},
		{"backup", "init", "--new", "--verify-key", "k", "--last", "1:short"},
		{"backup", "init", "--new", "--verify-key", "k", "extra"},
	} {
		if code, _, errText := runCLI(t, Env{}, args...); code != ExitUsage {
			t.Errorf("%v: exit %d %q", args, code, errText)
		}
	}
	// A verify key that does not read ends the run before anything.
	if code, _, errText := runCLI(t, Env{}, "backup", "init", "--new", "--verify-key", "no-such-file"); code != ExitFailed || !strings.Contains(errText, "--verify-key") {
		t.Errorf("a missing verify key: exit %d %q", code, errText)
	}
}

// Only the word `yes` signs the database's rows. Mutation: any answer that starts with y, an empty line, or an end of input is taken as yes.
func TestConfirmNoChainTakesOnlyYes(t *testing.T) {
	restores := []catalog.RestoreInfo{{Timeline: 2, Parent: 1, ForkLSN: "0/5000000", StoppedAt: "2026-12-01T08:00:00Z", PromotedAt: "2026-12-01T08:30:00Z", HeadID: 7}}
	for in, ok := range map[string]bool{"yes\n": true, "yes": true, " yes \r\n": true, "": false, "\n": false, "y\n": false, "YES\n": false, "yes please\n": false} {
		var out bytes.Buffer
		err := confirmNoChain(Env{Stdin: strings.NewReader(in), Stdout: &out}, "0123456789abcdef", restores)
		if (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
		// What is about to be signed is on the screen before the question.
		for _, want := range []string{"0123456789abcdef", "cut -c1-16", "timeline 2 after 1", "2026-12-01T08:30:00Z", "audit head 7", "type `yes`"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%q: the screen does not show %q", in, want)
			}
		}
	}
	if err := confirmNoChain(Env{Stdout: &bytes.Buffer{}}, "0123456789abcdef", nil); err == nil {
		t.Error("no standard input is not a yes")
	}
}

// Changed recipients are shown with both fingerprints and the way to put the owner's back, and only `yes` takes them. Mutation: another answer is
// taken as yes, or one of the two fingerprints is not shown.
func TestConfirmNewRecipientsTakesOnlyYes(t *testing.T) {
	for in, ok := range map[string]bool{"yes\n": true, "": false, "no\n": false, "y\n": false} {
		var out bytes.Buffer
		err := confirmNewRecipients(Env{Stdin: strings.NewReader(in), Stdout: &out}, []string{"1111111111111111"}, "2222222222222222")
		if (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
		for _, want := range []string{"1111111111111111", "2222222222222222", "ctrlz backup recipients FILE", "type `yes`"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%q: the screen does not show %q", in, want)
			}
		}
	}
}
