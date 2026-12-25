package domainapply

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Neither the intake key of the Inputs nor the key of a chosen certificate may print. It fails when either field goes back
// to a []byte.
func TestKeysDoNotPrint(t *testing.T) {
	const canary = "CANARY-key-do-not-print"
	k := secret.NewBytes([]byte(canary))
	in := Inputs{WebKey: k}
	tg := target{inst: &install{key: k}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%c"} {
		for name, v := range map[string]any{"inputs": in, "target": tg, "install": tg.inst, "install value": *tg.inst} {
			got := fmt.Sprintf(verb, v)
			for _, leak := range []string{canary, "67 65 78 65 82 89", "43414e415259", "0x43, 0x41"} {
				if strings.Contains(got, leak) {
					t.Errorf("%s of %s printed a key: %q", verb, name, got)
				}
			}
		}
	}
}
