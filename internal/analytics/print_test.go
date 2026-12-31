package analytics

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// A ConnConfig does not print its password. It fails when the field goes back to a string.
func TestConnConfigDoesNotPrintThePassword(t *testing.T) {
	const pw = "CANARY-password-do-not-print"
	c := ConnConfig{Password: secret.New(pw)}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{string(b)}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, c), fmt.Sprintf(verb, &c))
	}
	for _, got := range outputs {
		if strings.Contains(got, pw) || strings.Contains(got, fmt.Sprintf("%x", pw)) {
			t.Errorf("printed the password: %q", got)
		}
	}
}
