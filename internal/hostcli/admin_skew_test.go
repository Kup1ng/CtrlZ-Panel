package hostcli

import (
	"path"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// The skew text is the recovery path of a locked-out operator after a rollback, so it has to run as it is written (p7-admin-ops 10.10.2,
// 10.10.5): the directory of a reset is made for the container's user, because one of root's with mode 0700 refuses the new file, and no
// "..." stands after a command that takes no more words, because the tool refuses it as an extra argument.
func TestAdminSkewTextRunsAsItIsWritten(t *testing.T) {
	const makeDir = "install -d -m 700 -o 65532 -g 65532 $DIR"
	for cmd, tail := range map[string]string{
		"reset-password": `-v "$DIR:/out" admin ctrlz-admin reset-password --user NAME --out-file /out/otp`,
		"reset-totp":     `-v "$DIR:/out" admin ctrlz-admin reset-totp --user NAME --out-file /out/otp`,
		"unlock":         "-T admin ctrlz-admin unlock --user NAME",
		"sms pending":    "-T admin ctrlz-admin sms pending",
		"sms confirm":    "-T admin ctrlz-admin sms confirm ...",
		"sms discard":    "-T admin ctrlz-admin sms discard ...",
	} {
		got := skewText(cmd)
		if !strings.HasSuffix(got, tail) {
			t.Errorf("%s: the text does not end with %q: %s", cmd, tail, got)
		}
		reset := strings.HasPrefix(cmd, "reset-")
		if _, rest, found := strings.Cut(got, "set DIR="); found != reset {
			t.Errorf("%s: DIR is set %v, want %v: %s", cmd, found, reset, got)
		} else if dir, _, _ := strings.Cut(rest, " "); reset && (path.Dir(dir) != "/run" || !hostops.IsRunDirName(path.Base(dir))) {
			// A directory left behind holds a live password, so the sweep and the doctor row have to know its name.
			t.Errorf("%s: the sweep does not know %q", cmd, dir)
		}
		if strings.Contains(got, makeDir) != reset {
			t.Errorf("%s: the directory command is there %v, want %v: %s", cmd, !reset, reset, got)
		}
		if strings.Contains(got, "sudo ctrlz admin") {
			t.Errorf("%s: the text names the command that just failed: %s", cmd, got)
		}
	}
}
