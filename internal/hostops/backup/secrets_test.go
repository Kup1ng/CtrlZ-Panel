package backup

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

func secretsRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	root := filepath.Dir(r.env.Paths.Repo)
	p := &r.env.Paths
	p.SecretsDir, p.ComposeEnv, p.TrustDir = filepath.Join(root, "secrets"), filepath.Join(root, "compose.env"), filepath.Join(root, "trust")
	w := func(path, body string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w(filepath.Join(p.SecretsDir, "pg_admin_password"), "pw1")
	w(filepath.Join(p.SecretsDir, "kek_user_totp"), "key1")
	w(filepath.Join(p.SecretsDir, "kek_root"), "THE-ROOT-STAYS-OFF-THE-SERVER")
	w(p.ComposeEnv, "CTRLZ_PANEL_HOST=panel.example\n")
	w(filepath.Join(p.TrustDir, "root.json"), "{}")
	w(filepath.Join(p.TrustDir, "roots", "2.json"), "{}")
	return r
}

func (r *rig) secretLines() []catalog.Line {
	var out []catalog.Line
	for _, l := range r.lines() {
		if l.Kind == catalog.KindSecrets {
			out = append(out, l)
		}
	}
	return out
}

func TestSecretsSetHoldsTheListAndNotTheRoot(t *testing.T) {
	r := secretsRig(t)
	rep, err := r.env.SecretsRun(testCtx(), false)
	if err != nil || !rep.Written || rep.Reason != "changed" {
		t.Fatalf("%+v %v", rep, err)
	}
	ls := r.secretLines()
	if len(ls) != 1 || ls[0].Name != rep.Object {
		t.Fatalf("lines %+v", ls)
	}
	got := untar(t, r.open("secrets/"+rep.Object))
	for _, want := range []string{"secrets/pg_admin_password", "secrets/kek_user_totp", "compose.env", "trust/root.json", "trust/roots/2.json", "backup/recipients.txt", "backup/sign.key", "RELEASE"} {
		if _, ok := got[want]; !ok {
			t.Errorf("the set lacks %s; has %v", want, keysOf(got))
		}
	}
	for name, body := range got {
		if strings.Contains(name, "kek_root") || strings.Contains(string(body), "THE-ROOT-STAYS") {
			t.Errorf("%s: kek_root reached the set", name)
		}
		if !SecretsEntryOK(name) {
			t.Errorf("%s is no entry of the grammar", name)
		}
	}
	if strings.TrimSpace(string(got["RELEASE"])) != "1.0.0" || string(got["secrets/pg_admin_password"]) != "pw1" {
		t.Errorf("content: %q %q", got["RELEASE"], got["secrets/pg_admin_password"])
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify: %v", v.Problems)
	}
}

func keysOf(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSecretsRunWritesOnAChangeAndWeeklyOnly(t *testing.T) {
	r := secretsRig(t)
	ctx := testCtx()
	if rep, err := r.env.SecretsRun(ctx, false); err != nil || !rep.Written {
		t.Fatal(rep, err)
	}
	r.now = r.now.Add(5 * time.Minute)
	if rep, err := r.env.SecretsRun(ctx, false); err != nil || rep.Written {
		t.Fatalf("an unchanged set was written again: %+v %v", rep, err)
	}
	// The same bytes rewritten are no change; one byte more is.
	p := filepath.Join(r.env.Paths.SecretsDir, "pg_admin_password")
	if err := os.WriteFile(p, []byte("pw1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, _ := r.env.SecretsRun(ctx, false); rep.Written {
		t.Fatal("a rewrite with the same bytes counts as a change")
	}
	if err := os.WriteFile(p, []byte("pw2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, err := r.env.SecretsRun(ctx, false); err != nil || !rep.Written || rep.Reason != "changed" {
		t.Fatalf("%+v %v", rep, err)
	}
	r.now = r.now.Add(SecretsEvery - time.Hour)
	if rep, _ := r.env.SecretsRun(ctx, false); rep.Written {
		t.Fatal("written before the week was over")
	}
	r.now = r.now.Add(2 * time.Hour)
	if rep, err := r.env.SecretsRun(ctx, false); err != nil || !rep.Written || rep.Reason != "weekly" {
		t.Fatalf("%+v %v", rep, err)
	}
	if n := len(r.secretLines()); n != 3 {
		t.Fatalf("%d secrets lines", n)
	}
	// Forced twice in one second makes two names.
	a, _ := r.env.SecretsRun(ctx, true)
	b, _ := r.env.SecretsRun(ctx, true)
	if a.Object == "" || a.Object == b.Object {
		t.Fatalf("names %q %q", a.Object, b.Object)
	}
	if v := r.verify(); !v.OK() {
		t.Fatal(v.Problems)
	}
}

func TestSecretsSetRefusesAnIdentityAndLeavesNothing(t *testing.T) {
	r := secretsRig(t)
	if err := os.WriteFile(filepath.Join(r.env.Paths.SecretsDir, "oops.txt"), []byte("# x\nAGE-SECRET-KEY-1QQQQ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := r.env.SecretsRun(testCtx(), false)
	if !errors.Is(err, ErrIdentityOnServer) {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), "QQQQ") {
		t.Fatal("the error quotes the key")
	}
	if len(r.secretLines()) != 0 {
		t.Fatal("a line was written")
	}
	if ents, _ := os.ReadDir(filepath.Join(r.env.Paths.Repo, "secrets")); len(ents) != 0 {
		t.Fatalf("an object or a temporary file is left: %v", ents)
	}
	// The hash was not kept, so the next run, with the file gone, writes the set.
	_ = os.Remove(filepath.Join(r.env.Paths.SecretsDir, "oops.txt"))
	if rep, err := r.env.SecretsRun(testCtx(), false); err != nil || !rep.Written {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestSecretsSetSkipsLinksAndRefusesABigDirectory(t *testing.T) {
	r := secretsRig(t)
	if runtime.GOOS != "windows" {
		if err := os.Symlink("/etc/shadow", filepath.Join(r.env.Paths.SecretsDir, "link")); err != nil {
			t.Fatal(err)
		}
		rep, err := r.env.SecretsRun(testCtx(), false)
		if err != nil || rep.Skipped != 1 {
			t.Fatalf("%+v %v", rep, err)
		}
		if _, ok := untar(t, r.open("secrets/"+rep.Object))["secrets/link"]; ok {
			t.Fatal("a link was read")
		}
	}
	big := filepath.Join(r.env.Paths.SecretsDir, "big")
	if err := os.WriteFile(big, make([]byte, MaxSecretFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.SecretsRun(testCtx(), true); !errors.Is(err, ErrSecretsTooBig) {
		t.Fatalf("err %v", err)
	}
}

func TestSecretsRunNeedsARecipient(t *testing.T) {
	r := secretsRig(t)
	if err := os.Remove(r.env.Paths.RecipientsFile()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.SecretsRun(testCtx(), true); err == nil {
		t.Fatal("a set was written with no recipient")
	}
}

func TestSecretsEntryGrammar(t *testing.T) {
	ok := []string{"compose.env", "RELEASE", "secrets/kek_x", "trust/roots/2.json", "backup/sign.key"}
	bad := []string{"", "../x", "/etc/passwd", "secrets/../../x", "secrets/", "other/x", `secrets\x`, "trust/a/b/c/d/e/f/g", "secrets//x", "./compose.env"}
	for _, n := range ok {
		if !SecretsEntryOK(n) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range bad {
		if SecretsEntryOK(n) {
			t.Errorf("%q accepted", n)
		}
	}
}
