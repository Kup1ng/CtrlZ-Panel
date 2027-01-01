package hostcli

import (
	"testing"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
)

// hintOK here and admincli.HintTypeable are two copies of one rune rule: `sms pending` prints a confirm template only for a hint the
// second passes, and the host tool takes it only when the first passes too (p7-admin-ops 10.10.2, 10.10.3). A rune that one judges
// otherwise is a printed line that the tool refuses. Every code point is walked; the byte rule, which only the tool has here, is added.
func TestHintRuleOfTheToolIsTheOneOfSMSPending(t *testing.T) {
	bad := 0
	for r := rune(0); r <= unicode.MaxRune && bad < 10; r++ {
		h := "1" + string(r) + "2"
		byteRule := r >= 0x20 && r != 0x7f
		if got, want := hintOK(h), admincli.HintTypeable(h) && byteRule; got != want {
			bad++
			t.Errorf("U+%04X: hintOK is %v, the template rule with the byte rule is %v", r, got, want)
		}
	}
	for _, h := range []string{"\xff", "1\xc3"} {
		if hintOK(h) || admincli.HintTypeable(h) {
			t.Errorf("%q is not UTF-8 and was taken", h)
		}
	}
}
