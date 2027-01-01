package rehearse

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// X9 (13.2): a check that fails with a secret, a phone and a domain in its error leaves none of them in the record, in the detail of the
// ops_runs row or in the error that Run returns; only the status of the check is kept.
func TestCanariesStayOutOfTheRecord(t *testing.T) {
	canary := "CANARY-SECRET-7f3a +989121234567 canary-tenant.example.ir"
	rig := &fakeRig{answers: map[int]error{2: errors.New(canary)}}
	rep, err := Run(context.Background(), cfgFor(t, rig))
	if err == nil {
		t.Fatal("a failed check passed")
	}
	b, _ := os.ReadFile(rep.File)
	all := string(b) + err.Error()
	for k, v := range rep.Detail() {
		all += k + "=" + strings.TrimSpace(toString(v))
	}
	for _, c := range strings.Fields(canary) {
		if strings.Contains(all, c) {
			t.Errorf("%q is in the record, the detail or the error", c)
		}
	}
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
