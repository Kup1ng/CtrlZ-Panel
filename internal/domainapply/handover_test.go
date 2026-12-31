package domainapply

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The hand over of the web hosts to the panel's own certificates (p6-ops 5.11 items 3 and 7).

// pruneAnswer is `domain-apply --prune` as the script runs it: its standard output.
func (w *world) pruneAnswer() string {
	w.t.Helper()
	var out, errs bytes.Buffer
	vars := map[string]string{varEnvFile: w.envf, varTLSDir: w.dir}
	code := Run(context.Background(), []string{"--prune"}, Env{Getenv: func(k string) string { return vars[k] }, Stdout: &out, Stderr: &errs, Now: func() time.Time { return now }})
	if code != 0 {
		w.t.Fatalf("--prune answered %d: %s", code, errs.String())
	}
	return out.String()
}

// Each host leaves the stopgap when its own certificate is there, and --prune says `own` only once all three have. Catches: a
// stopgap snippet removed before a certificate passes for its host, the word printed while one host is still on the stopgap
// (the script would turn the timer off and that host would never be renewed), and the word never printed.
func TestTheHandOverFromTheStopgapHostByHost(t *testing.T) {
	w := newWorld(t)
	const stem = "ctrlz-web-20261203010203"
	line := "tls /data/ctrlz-tls/" + stem + ".crt /data/ctrlz-tls/" + stem + ".key\n"
	put := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(w.dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(stem+".crt", "c")
	put(stem+".key", "k")
	hosts := []string{"panel.example.ir", "admin.example.ir", "verify.example.ir"}
	for _, h := range hosts {
		put(snippetName(h), line)
	}
	src := w.applied()
	on := func() (stopgap int) {
		t.Helper()
		files := w.files()
		for _, h := range hosts {
			if files[snippetName(h)] == "" {
				t.Fatalf("%s has no snippet", h)
			}
			if files[snippetName(h)] == line {
				stopgap++
			}
		}
		return stopgap
	}
	step := func(wantStopgap int, wantWord string) {
		t.Helper()
		if _, err := w.certsOnly(src); err != nil {
			t.Fatal(err)
		}
		if err := w.certsCommit(src); err != nil {
			t.Fatal(err)
		}
		if got := w.pruneAnswer(); got != wantWord {
			t.Errorf("with %d hosts on the stopgap --prune printed %q, want %q", wantStopgap, got, wantWord)
		}
		if got := on(); got != wantStopgap {
			t.Fatalf("%d hosts on the stopgap, want %d", got, wantStopgap)
		}
		_, err := os.Stat(filepath.Join(w.dir, stem+".key"))
		if (err == nil) != (wantStopgap > 0) {
			t.Fatalf("the stopgap's key with %d hosts on it: %v", wantStopgap, err)
		}
	}
	step(3, "")
	// The admin certificate comes first: one host moves.
	src.certs = append(src.certs, w.web("admin.example.ir", "admin", 60*24*time.Hour))
	step(2, "")
	// The panel certificate names the claim host too, so the other two move together.
	pc, _ := w.cert(certcheck.HostNames(certcheck.Panel, "panel.example.ir"), 60*24*time.Hour, nil)
	pc.Kind = "panel"
	src.certs = append(src.certs, pc)
	step(0, "own\n")
}

// The owner's chosen row is what the host serves, a renewal does not replace it, and without the choice the row that ends last
// serves again. Catches: the apply step reading no choice, or reading the panel's for the admin host, and a chosen row that does
// not name the claim host taking the claim host too.
func TestARenewalDoesNotReplaceTheOwnersChoice(t *testing.T) {
	w := newWorld(t)
	chosen := w.web("panel.example.ir", "panel", 30*24*time.Hour)
	issued, _ := w.cert(certcheck.HostNames(certcheck.Panel, "panel.example.ir"), 60*24*time.Hour, nil)
	issued.Kind = "panel"
	admin := w.web("admin.example.ir", "admin", 60*24*time.Hour)
	src := w.applied(issued, chosen, admin)
	snippet := func(host string) string { return w.files()[snippetName(host)] }
	want := func(host string, kind certcheck.Kind, id uuid.UUID) {
		t.Helper()
		if got := snippet(host); got != snippetText(kind, id) {
			t.Fatalf("%s serves %q, want the row %s", host, got, id)
		}
	}
	want("panel.example.ir", certcheck.Panel, issued.ID)

	src.settings.PinnedPanelCertID = &chosen.ID
	if changed, err := w.certsOnly(src); err != nil || !changed {
		t.Fatalf("the choice: changed %v, err %v", changed, err)
	}
	if err := w.certsCommit(src); err != nil {
		t.Fatal(err)
	}
	want("panel.example.ir", certcheck.Panel, chosen.ID)
	want("verify.example.ir", certcheck.Panel, issued.ID)
	want("admin.example.ir", certcheck.Admin, admin.ID)

	renewal, _ := w.cert(certcheck.HostNames(certcheck.Panel, "panel.example.ir"), 90*24*time.Hour, nil)
	renewal.Kind = "panel"
	src.certs = append(src.certs, renewal)
	if _, err := w.certsOnly(src); err != nil {
		t.Fatal(err)
	}
	if err := w.certsCommit(src); err != nil {
		t.Fatal(err)
	}
	want("panel.example.ir", certcheck.Panel, chosen.ID)
	want("verify.example.ir", certcheck.Panel, renewal.ID)

	src.settings.PinnedPanelCertID = nil
	if changed, err := w.certsOnly(src); err != nil || !changed {
		t.Fatalf("back to automatic: changed %v, err %v", changed, err)
	}
	want("panel.example.ir", certcheck.Panel, renewal.ID)
}
