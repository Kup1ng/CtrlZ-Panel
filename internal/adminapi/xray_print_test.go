package adminapi

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// The verdict of a checked fragment carries the fragment, a credential of an exit, so printing the verdict must not print
// it. It fails when fragmentChecked.normal goes back to a []byte. It needs no database: run it with -short.
func TestACheckedFragmentDoesNotPrint(t *testing.T) {
	tbl, err := xrayschema.For(xrayschema.Releases()[0])
	if err != nil {
		t.Fatal(err)
	}
	// xrayExitID is the user id of the test exit, the secret of this fragment.
	chk, err := checkFragment(tbl, xrayFragment("203.0.113.7", ""), nil, false, "fragment")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(chk.normal.Reveal()), xrayExitID) {
		t.Fatal("the normal form lost the user id, so the check below would judge nothing")
	}
	// The first bytes of the normal form in the ways fmt writes a byte slice: decimal, spaced characters and hex.
	head := chk.normal.Reveal()[:8]
	leaks := []string{xrayExitID, strings.Trim(fmt.Sprintf("%d", head), "[]"), strings.Trim(fmt.Sprintf("%c", head), "[]"), fmt.Sprintf("%x", head)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%c"} {
		for name, v := range map[string]any{"verdict": chk, "pointer": &chk} {
			out := fmt.Sprintf(verb, v)
			for _, leak := range leaks {
				if strings.Contains(out, leak) {
					t.Errorf("%s of the %s printed the fragment: %q", verb, name, out)
					break
				}
			}
		}
	}
}
