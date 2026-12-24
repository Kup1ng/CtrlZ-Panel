package hostcli

import (
	"context"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/phone"
)

// Linux only: the host lock the command takes needs Linux.

type fakePhoneHost struct {
	notes []map[string]string
	list  string
}

func (h *fakePhoneHost) Live(_ context.Context, s string) (string, error) {
	if strings.Contains(s, "'user|'") {
		return h.list, nil
	}
	return "taken|0\n", nil
}
func (h *fakePhoneHost) Note(_ context.Context, f map[string]string) error {
	h.notes = append(h.notes, f)
	return nil
}

// `restore phone` reads the choice from standard input, writes one note with no number, and prints masked numbers only.
func TestRestorePhoneThroughTheCommand(t *testing.T) {
	e, _ := restoreEnv(t)
	tn := "00000000-0000-4000-8000-0000000000a1"
	u := "00000000-0000-4000-8000-0000000000c1"
	h := &fakePhoneHost{list: "user|" + u + "|+989121111111\nkept|" + u + "|+989122222222\n"}
	d := RestoreDeps{PhoneHost: func(*restore.RealHost, backup.AdminRecorder) phone.Host { return h }}
	e.Stdin = strings.NewReader("1\n")
	code, out, errs := runRestoreCLI(t, e, d, "phone", tn)
	if code != ExitOK || len(h.notes) != 1 || h.notes[0]["choice"] != "changed" {
		t.Fatalf("exit %d, notes %v, err %q", code, h.notes, errs)
	}
	if strings.Contains(out, "2222222") || strings.Contains(out, "1111111") {
		t.Fatalf("a whole number was printed: %q", out)
	}
	e.Stdin = strings.NewReader("9\n")
	if code, _, _ := runRestoreCLI(t, e, d, "phone", tn); code != ExitFailed || len(h.notes) != 1 {
		t.Fatalf("a bad answer: exit %d, %d notes", code, len(h.notes))
	}
}
