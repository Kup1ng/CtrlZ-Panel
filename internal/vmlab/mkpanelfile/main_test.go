package main

import (
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/rootcmd"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The file this tool makes is read by `restore rehearse` through hostops.VerifyFirstEntry, so that is the reader the test asks.
// Mutations caught: a kind other than panel, a tag that is not written, or a signature by too few root keys.
func TestTheFileIsOneTheRehearsalAccepts(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	env := rootcmd.Env{Stdout: io.Discard, Stderr: io.Discard}
	cli := func(args ...string) {
		t.Helper()
		if code := rootcmd.Run(t.Context(), args, env); code != 0 {
			t.Fatalf("ctrlz root %s: exit %d", args[0], code)
		}
	}
	policy := filepath.Join(dir, "policy.key")
	cli("keygen", "--out", policy, "--i-understand-online")
	rootDir := filepath.Join(dir, "root")
	cli("init", "--out-dir", rootDir, "--policy-pub", policy+".pub", "--i-understand-online")
	rootPath := filepath.Join(rootDir, trust.RootFile)
	keys := []string{filepath.Join(rootDir, "root-1.key"), filepath.Join(rootDir, "root-2.key")}

	out := filepath.Join(dir, "panel.ctrlz")
	if err := Make("1.0.0", rootPath, keys, out, now); err != nil {
		t.Fatal(err)
	}
	root, err := trust.ReadRootFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	m, err := hostops.VerifyFirstEntry(out, root, now)
	if err != nil {
		t.Fatal(err)
	}
	if m.GetTag() != "1.0.0" {
		t.Errorf("tag %q", m.GetTag())
	}
	if err := Make("1.0.0", rootPath, keys[:1], filepath.Join(dir, "one.ctrlz"), now); err == nil {
		t.Error("a file signed by one root key was accepted: the root's threshold is two")
	}
}
