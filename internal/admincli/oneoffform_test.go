package admincli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
)

// The refusal of a command that has no --out-file is all an operator has to go on, and the line it gives is typed as it is written on the
// release that printed it: it names the console service, which has no inbox and no `app` network (T-567). The refusal comes before any
// connection, so this needs no database. Mutation caught: the text naming `admin` again.
func TestTheOneOffFormOfARefusalNamesTheConsoleService(t *testing.T) {
	var out, errb bytes.Buffer
	code := admincli.RunWith(context.Background(), []string{"bootstrap", "--username", "root"}, admincli.Env{Stdout: &out, Stderr: &errb})
	if code != 2 || !strings.Contains(errb.String(), ` -v "$dir:/out" admin-cli ctrlz-admin `) {
		t.Errorf("exit %d, %q", code, errb.String())
	}
}
