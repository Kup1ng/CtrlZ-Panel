package domainapply

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The certificates-only run of p6-ops 5.6: what the daily timer does for hosts that are already applied.

func (w *world) certsOnly(src *fakeSource) (bool, error) {
	return CertsOnly(context.Background(), Inputs{Source: src, EnvFile: w.envf, TLSDir: w.dir, WebKey: secret.NewBytes(w.webPEM), Now: now, Roots: w.pool, Out: &bytes.Buffer{}, Log: &bytes.Buffer{}})
}

func (w *world) certsCommit(src *fakeSource) error {
	return CertsCommit(context.Background(), Inputs{Source: src, EnvFile: w.envf, TLSDir: w.dir, WebKey: secret.NewBytes(w.webPEM), Now: now, Roots: w.pool, Out: &bytes.Buffer{}, Log: &bytes.Buffer{}})
}

func (w *world) certsRestore() error {
	return CertsRestore(Inputs{EnvFile: w.envf, TLSDir: w.dir})
}

// applied runs the whole first apply the way the script does (Apply, the .env put in place, Commit) and returns the source.
func (w *world) applied(certs ...store.DomainApplyCert) *fakeSource {
	w.t.Helper()
	src := &fakeSource{settings: settings(), certs: certs}
	env, _, err := w.apply(src)
	if err != nil {
		w.t.Fatal(err)
	}
	w.writeEnv(env)
	if _, err := w.commit(src); err != nil {
		w.t.Fatal(err)
	}
	return src
}

func (w *world) web(host string, kind string, life time.Duration) store.DomainApplyCert {
	c, _ := w.cert([]string{host}, life, nil)
	c.Kind = kind
	return c
}

func TestCertsOnlyWithNothingNewChangesNothing(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 60*24*time.Hour), w.web("admin.example.ir", "admin", 60*24*time.Hour)
	src := w.applied(pc, ac)
	before := w.files()
	changed, err := w.certsOnly(src)
	if err != nil || changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	after := w.files()
	if len(after) != len(before) {
		t.Fatalf("the directory changed: %v -> %v", keysOf(before), keysOf(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("%s changed", k)
		}
	}
}

// A renewed row (a longer one) moves the snippet to the new pair and keeps the old snippet as .prev; the commit records the two
// ids and drops the .prev; the old pair stays until --prune, so a restart of the old Caddy still finds its files.
func TestCertsOnlyMovesTheSnippetKeepsPrevAndCommitRecords(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 40*24*time.Hour), w.web("admin.example.ir", "admin", 40*24*time.Hour)
	cc := w.web("verify.example.ir", "panel", 40*24*time.Hour)
	src := w.applied(pc, ac, cc)
	oldSnip := w.files()[snippetName("panel.example.ir")]
	// The claim host's row is a third id, which both commits record for the admin to compare with.
	if got := src.commits[0].ClaimCert; got == nil || *got != cc.ID {
		t.Fatalf("the full apply recorded the claim certificate %v, want %v", got, cc.ID)
	}

	newPanel := w.web("panel.example.ir", "panel", 80*24*time.Hour)
	src.certs = append(src.certs, newPanel)
	changed, err := w.certsOnly(src)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	files := w.files()
	if got := files[snippetName("panel.example.ir")]; got != snippetText(certcheck.Panel, newPanel.ID) {
		t.Fatalf("the snippet is %q", got)
	}
	if files[snippetName("panel.example.ir")+".prev"] != oldSnip {
		t.Fatal("the snippet that was replaced is not kept")
	}
	crtOld, _ := pairNames(certcheck.Panel, pc.ID)
	if _, ok := files[crtOld]; !ok {
		t.Fatal("the old pair was removed before Caddy moved")
	}
	if _, ok := files[snippetName("admin.example.ir")+".prev"]; ok {
		t.Fatal("a .prev for a snippet that did not change")
	}

	if err := w.certsCommit(src); err != nil {
		t.Fatal(err)
	}
	last := src.certCommits[len(src.certCommits)-1]
	if last.PanelCert == nil || *last.PanelCert != newPanel.ID || last.AdminCert == nil || *last.AdminCert != ac.ID {
		t.Fatalf("recorded %+v", last)
	}
	if last.ClaimCert == nil || *last.ClaimCert != cc.ID { // without it every timer run clears the claim id
		t.Fatalf("recorded the claim certificate %v, want %v", last.ClaimCert, cc.ID)
	}
	if len(src.commits) != 1 {
		t.Fatalf("the hosts commit ran %d times; a certificate renewal must not touch the hosts", len(src.commits))
	}
	if _, err := os.Stat(filepath.Join(w.dir, snippetName("panel.example.ir")+".prev")); err == nil {
		t.Fatal(".prev outlived the commit")
	}
	if err := w.prune(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.files()[crtOld]; ok {
		t.Fatal("the old pair is still there after the prune")
	}
}

// After a failure --certs-restore puts the old snippet back, and the files are again what the running Caddy loaded.
func TestCertsRestorePutsTheOldSnippetBack(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 40*24*time.Hour), w.web("admin.example.ir", "admin", 40*24*time.Hour)
	src := w.applied(pc, ac)
	oldSnip := w.files()[snippetName("panel.example.ir")]
	src.certs = append(src.certs, w.web("panel.example.ir", "panel", 80*24*time.Hour))
	if _, err := w.certsOnly(src); err != nil {
		t.Fatal(err)
	}
	if err := w.certsRestore(); err != nil {
		t.Fatal(err)
	}
	files := w.files()
	if files[snippetName("panel.example.ir")] != oldSnip {
		t.Fatal("the old snippet is not back")
	}
	if _, ok := files[snippetName("panel.example.ir")+".prev"]; ok {
		t.Fatal(".prev stayed after the restore")
	}
	// Nothing was recorded.
	if len(src.certCommits) != 0 {
		t.Fatal("columns were set for a failed run")
	}
}

// A host with no snippet that gets a certificate: the .prev is empty, and a restore removes the snippet again.
func TestCertsOnlyForAHostThatHadNoSnippet(t *testing.T) {
	w := newWorld(t)
	src := w.applied(w.web("panel.example.ir", "panel", 60*24*time.Hour)) // no admin certificate: private CA
	if _, ok := w.files()[snippetName("admin.example.ir")]; ok {
		t.Fatal("setup: the admin host has a snippet")
	}
	ac := w.web("admin.example.ir", "admin", 60*24*time.Hour)
	src.certs = append(src.certs, ac)
	changed, err := w.certsOnly(src)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	files := w.files()
	if _, ok := files[snippetName("admin.example.ir")]; !ok {
		t.Fatal("no snippet for the admin host")
	}
	if prev, ok := files[snippetName("admin.example.ir")+".prev"]; !ok || prev != "" {
		t.Fatalf("the kept snippet of a host that had none is %q (present %v), want an empty file", prev, ok)
	}
	if err := w.certsRestore(); err != nil {
		t.Fatal(err)
	}
	files = w.files()
	if _, ok := files[snippetName("admin.example.ir")]; ok {
		t.Fatal("the restore left the snippet of a host that had none")
	}
	if _, ok := files[snippetName("admin.example.ir")+".prev"]; ok {
		t.Fatal(".prev stayed")
	}
}

// A certificate that no longer passes the rule drops the host to the private CA (no snippet), and a restore brings it back.
func TestCertsOnlyDropsAnEndedCertificateToThePrivateCA(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 60*24*time.Hour), w.web("admin.example.ir", "admin", 60*24*time.Hour)
	src := w.applied(pc, ac)
	src.certs = []store.DomainApplyCert{ac}
	changed, err := w.certsOnly(src)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if _, ok := w.files()[snippetName("panel.example.ir")]; ok {
		t.Fatal("the snippet of a host with no certificate stayed")
	}
	if err := w.certsRestore(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.files()[snippetName("panel.example.ir")]; !ok {
		t.Fatal("the restore did not bring the snippet back")
	}
}

// A row that is being revoked is picked only when no other covers the host (5.5).
func TestCertsOnlyPrefersARowThatIsNotBeingRevoked(t *testing.T) {
	w := newWorld(t)
	short := w.web("panel.example.ir", "panel", 30*24*time.Hour)
	ac := w.web("admin.example.ir", "admin", 60*24*time.Hour)
	src := w.applied(short, ac)
	long := w.web("panel.example.ir", "panel", 90*24*time.Hour)
	long.Revoked = true
	src.certs = append(src.certs, long)
	changed, err := w.certsOnly(src)
	if err != nil || changed {
		t.Fatalf("a revoked longer row moved the snippet: changed %v, err %v", changed, err)
	}
	// Alone, it serves: the choice never leaves a host with nothing while a valid row exists.
	src.certs = []store.DomainApplyCert{long, ac}
	if changed, err = w.certsOnly(src); err != nil || !changed {
		t.Fatalf("the revoked row is the last resort: changed %v, err %v", changed, err)
	}
}

// With no host applied (a fresh install, or a domain change pending) the timer does nothing and says so.
func TestCertsOnlyRefusesHostsThatAreNotApplied(t *testing.T) {
	w := newWorld(t)
	src := &fakeSource{settings: settings(), certs: []store.DomainApplyCert{w.web("panel.example.ir", "panel", 60*24*time.Hour)}}
	changed, err := w.certsOnly(src)
	if !errors.Is(err, ErrNotApplied) || changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if len(w.files()) != 0 {
		t.Fatalf("files were written for hosts that are not applied: %v", keysOf(w.files()))
	}
	// A domain change that is pending after an apply is the same.
	w2 := newWorld(t)
	src2 := w2.applied(w2.web("panel.example.ir", "panel", 60*24*time.Hour))
	src2.settings.PanelHost = "other.example.ir"
	if _, err := w2.certsOnly(src2); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("a pending domain change: %v", err)
	}
	if err := w2.certsCommit(src2); !errors.Is(err, ErrNotApplied) {
		t.Fatalf("commit with a pending domain change: %v", err)
	}
}

// A run cut off after it wrote the files leaves a .prev. The next run must say `changed` again, so Caddy is restarted before
// anything is recorded, and it must keep the oldest .prev.
func TestCertsOnlyAfterACutOffRunStillAsksForARestartAndKeepsTheOldestPrev(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 40*24*time.Hour), w.web("admin.example.ir", "admin", 40*24*time.Hour)
	src := w.applied(pc, ac)
	oldSnip := w.files()[snippetName("panel.example.ir")]
	mid := w.web("panel.example.ir", "panel", 70*24*time.Hour)
	src.certs = append(src.certs, mid)
	if _, err := w.certsOnly(src); err != nil {
		t.Fatal(err)
	}
	// Another renewal arrives before the next run.
	last := w.web("panel.example.ir", "panel", 85*24*time.Hour)
	src.certs = append(src.certs, last)
	changed, err := w.certsOnly(src)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if got := w.files()[snippetName("panel.example.ir")+".prev"]; got != oldSnip {
		t.Fatal("the .prev of the cut-off run was overwritten: a restore would go back to a snippet Caddy never loaded")
	}
	// And with no new row at all, the leftover alone says changed.
	changed, err = w.certsOnly(src)
	if err != nil || !changed {
		t.Fatalf("a leftover .prev must still say changed: %v %v", changed, err)
	}
	if err := w.certsCommit(src); err != nil {
		t.Fatal(err)
	}
	if changed, err = w.certsOnly(src); err != nil || changed {
		t.Fatalf("after the commit nothing is left to do: %v %v", changed, err)
	}
}

// If the database refuses the commit, the .prev files stay, so the next run restarts Caddy before it records.
func TestCertsCommitFailureKeepsPrev(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 40*24*time.Hour), w.web("admin.example.ir", "admin", 40*24*time.Hour)
	src := w.applied(pc, ac)
	src.certs = append(src.certs, w.web("panel.example.ir", "panel", 80*24*time.Hour))
	if _, err := w.certsOnly(src); err != nil {
		t.Fatal(err)
	}
	src.commitErr = errors.New("db down")
	if err := w.certsCommit(src); err == nil {
		t.Fatal("a failed update was reported as done")
	}
	if _, ok := w.files()[snippetName("panel.example.ir")+".prev"]; !ok {
		t.Fatal(".prev was removed although nothing was recorded")
	}
}

// The commit records only if the snippets are the planned ones: a certificate that appeared after the first run is not
// written into the columns without its files.
func TestCertsCommitRefusesSnippetsThatAreNotThePlans(t *testing.T) {
	w := newWorld(t)
	pc, ac := w.web("panel.example.ir", "panel", 40*24*time.Hour), w.web("admin.example.ir", "admin", 40*24*time.Hour)
	src := w.applied(pc, ac)
	src.certs = append(src.certs, w.web("panel.example.ir", "panel", 80*24*time.Hour))
	if err := w.certsCommit(src); err == nil {
		t.Fatal("recorded a certificate whose snippet was never written")
	}
	if len(src.certCommits) != 0 {
		t.Fatal("columns were set")
	}
}

// The host script's own pair (ctrlz-acme-renew) serves a host with no uploaded certificate; --certs-only leaves it.
func TestCertsOnlyLeavesTheHostScriptsSnippetAlone(t *testing.T) {
	w := newWorld(t)
	src := w.applied(w.web("admin.example.ir", "admin", 60*24*time.Hour))
	crt, key := "ctrlz-web-20261101000000.crt", "ctrlz-web-20261101000000.key"
	for _, n := range []string{crt, key} {
		if err := os.WriteFile(filepath.Join(w.dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snip := "tls " + caddyTLSDir + "/" + crt + " " + caddyTLSDir + "/" + key + "\n"
	if err := os.WriteFile(filepath.Join(w.dir, snippetName("panel.example.ir")), []byte(snip), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := w.certsOnly(src)
	if err != nil || changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	if got := w.files()[snippetName("panel.example.ir")]; got != snip {
		t.Fatal("the host script's snippet was touched")
	}
}

// Run: the exit codes the script reads, and the one word on the standard output.
func TestRunCertsExitCodesAndOutput(t *testing.T) {
	// Run reads the embedded public roots, which no test chain verifies to, so this host has no certificate: it is applied and runs
	// on the private CA, and a .prev left by a cut-off run is what makes the run say `changed`.
	w := newWorld(t)
	src := w.applied()
	keyFile := filepath.Join(t.TempDir(), "web_intake_key")
	if err := os.WriteFile(keyFile, w.webPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{varKeyFile: keyFile, varEnvFile: w.envf, varTLSDir: w.dir}
	run := func(arg string, s *fakeSource) (int, string) {
		var out, errb bytes.Buffer
		code := Run(context.Background(), []string{arg}, Env{Getenv: func(k string) string { return vars[k] }, Stdout: &out, Stderr: &errb, Now: func() time.Time { return now }, Source: s})
		if strings.Contains(errb.String(), "BEGIN") {
			t.Fatal("a key reached the log")
		}
		return code, out.String()
	}
	if code, out := run("--certs-only", src); code != 0 || out != "unchanged\n" {
		t.Fatalf("unchanged: code %d out %q", code, out)
	}
	if err := os.WriteFile(filepath.Join(w.dir, snippetName("panel.example.ir")+".prev"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := run("--certs-only", src); code != 0 || out != "changed\n" {
		t.Fatalf("changed: code %d out %q", code, out)
	}
	if code, out := run("--certs-commit", src); code != 0 || out != "" {
		t.Fatalf("commit: code %d out %q", code, out)
	}
	src.settings.PanelHost = "moved.example.ir"
	if code, _ := run("--certs-only", src); code != exitNotApplied {
		t.Fatalf("a pending domain change: code %d, want %d", code, exitNotApplied)
	}
	if code, _ := run("--certs-restore", src); code != 0 {
		t.Fatalf("restore: code %d", code)
	}
	var errb bytes.Buffer
	if code := Run(context.Background(), []string{"--certs-bogus"}, Env{Stderr: &errb}); code != 2 {
		t.Fatalf("usage: code %d", code)
	}
}

// O6-r1-10: a symlink at the snippet's place (Caddy shares the directory and the user) must not be followed and copied into the
// Caddy volume as the .prev file. The snippet is replaced as a foreign one, the .prev is empty, and the target is untouched.
func TestCertsOnlyNeverCopiesTheTargetOfASymlinkedSnippet(t *testing.T) {
	w := newWorld(t)
	src := w.applied(w.web("panel.example.ir", "panel", 60*24*time.Hour))
	secret := filepath.Join(t.TempDir(), "pg_domain_apply_password")
	const secretText = "not-for-caddy"
	if err := os.WriteFile(secret, []byte(secretText), 0o600); err != nil {
		t.Fatal(err)
	}
	snip := filepath.Join(w.dir, snippetName("panel.example.ir"))
	if err := os.Remove(snip); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, snip); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	changed, err := w.certsOnly(src)
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	for name, content := range w.files() {
		if strings.Contains(content, secretText) {
			t.Fatalf("%s holds the target of the symlink", name)
		}
	}
	if prev, ok := w.files()[snippetName("panel.example.ir")+".prev"]; !ok || prev != "" {
		t.Fatalf("the kept snippet is %q (present %v), want an empty file", prev, ok)
	}
	if b, _ := os.ReadFile(secret); string(b) != secretText {
		t.Fatal("the target changed")
	}
	if fi, err := os.Lstat(snip); err != nil || !fi.Mode().IsRegular() {
		t.Fatal("the snippet is still a link")
	}
}

// Once the issuer takes over a server that ran on the stopgap script, the script renews nothing unless all three snippets are its
// own, so the one run has to move all three to issued rows. The issuer's panel row names the claim host (certcheck.HostNames);
// a row of the panel host alone would leave the claim host on the script's pair, which nothing renews any more.
func TestCertsOnlyMovesAllThreeSitesToTheIssuedRows(t *testing.T) {
	const stem = "ctrlz-web-20261203010203"
	w := newWorld(t)
	src := w.applied()
	for _, n := range []string{stem + ".crt", stem + ".key"} {
		if err := os.WriteFile(filepath.Join(w.dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	line := "tls /data/ctrlz-tls/" + stem + ".crt /data/ctrlz-tls/" + stem + ".key\n"
	for _, h := range []string{"panel.example.ir", "admin.example.ir", "verify.example.ir"} {
		if err := os.WriteFile(filepath.Join(w.dir, snippetName(h)), []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	panel, _ := w.cert(certcheck.HostNames(certcheck.Panel, "panel.example.ir"), 80*24*time.Hour, nil)
	panel.Kind = "panel"
	admin := w.web("admin.example.ir", "admin", 80*24*time.Hour)
	src.certs = []store.DomainApplyCert{panel, admin}
	if changed, err := w.certsOnly(src); err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	files := w.files()
	for host, want := range map[string]string{
		"panel.example.ir":  snippetText(certcheck.Panel, panel.ID),
		"verify.example.ir": snippetText(certcheck.Panel, panel.ID),
		"admin.example.ir":  snippetText(certcheck.Admin, admin.ID),
	} {
		if got := files[snippetName(host)]; got != want {
			t.Errorf("the snippet of %s is %q, want %q", host, got, want)
		}
	}
}
