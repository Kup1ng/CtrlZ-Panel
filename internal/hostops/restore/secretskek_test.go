package restore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// TestReplaceKeepsALiveKeyLineTheObjectLacks (C1R-SEC-r2-2, R2-8): `--secrets` over a live server must not destroy a newer key line. The object holds 1 and 2, the
// server 1, 2 and 3; the result holds all three and 3 is still the newest. Mutation: writing the object's file as it is drops line 3 and fails the first check.
func TestReplaceKeepsALiveKeyLineTheObjectLacks(t *testing.T) {
	r := newSecretsRig(t)
	wf(t, filepath.Join(r.cfg.Dir, "kek_sms_cred"), keyText("sms_cred", 1, 2, 3), 0o644)
	set := fullSet()
	set.Entries["secrets/kek_sms_cred"] = secret.NewBytes([]byte(keyText("sms_cred", 1, 2)))
	r.setOpen(set, 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "kek_sms_cred"))
	for _, n := range []int{1, 2, 3} {
		if !strings.Contains(string(b), keyLineText(n)) {
			t.Errorf("key line %d is not in the placed file", n)
		}
	}
	if !strings.Contains(r.out.String(), "kept") || strings.Contains(r.out.String(), keyLineText(3)[2:]) {
		t.Errorf("output: %q", r.out.String())
	}
}

// TestReplaceTakesTheObjectsNewerLineAndKeepsTheServersOlderOne: the object is the newer one here, and a line only the server has stays below it.
func TestReplaceTakesTheObjectsNewerLineAndKeepsTheServersOlderOne(t *testing.T) {
	r := newSecretsRig(t)
	wf(t, filepath.Join(r.cfg.Dir, "kek_sms_cred"), keyText("sms_cred", 1, 2), 0o644)
	set := fullSet()
	set.Entries["secrets/kek_sms_cred"] = secret.NewBytes([]byte(keyText("sms_cred", 2, 3)))
	r.setOpen(set, 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "kek_sms_cred"))
	for _, n := range []int{1, 2, 3} {
		if !strings.Contains(string(b), keyLineText(n)) {
			t.Errorf("key line %d is not in the placed file", n)
		}
	}
}

// TestReplaceRefusesAKeyNumberWithOtherBytes: the same number with different key bytes cannot be merged; nothing is replaced.
func TestReplaceRefusesAKeyNumberWithOtherBytes(t *testing.T) {
	r := newSecretsRig(t)
	live := keyText("sms_cred", 1, 2)
	wf(t, filepath.Join(r.cfg.Dir, "kek_sms_cred"), live, 0o644)
	other := "# ctrlz keyring domain=sms_cred\n" + keyLineText(1) + "\n2" + keyLineText(5)[1:] + "\n"
	set := fullSet()
	set.Entries["secrets/kek_sms_cred"] = secret.NewBytes([]byte(other))
	r.setOpen(set, 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err == nil {
		t.Fatal("a conflicting key line was merged")
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "kek_sms_cred"))
	if string(b) != live {
		t.Fatalf("the live file changed: %q", b)
	}
}
