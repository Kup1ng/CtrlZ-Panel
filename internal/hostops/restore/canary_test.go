package restore

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// canaries are a secret, a phone and a domain: what a database or a client prints when a statement or a verb fails (13.2 X9). None of them
// may reach an error, an output line or a file of a host command, so every verb of the real host reports an exit code and nothing the
// program said.
var canaries = []string{"CANARY-SECRET-kek_user_totp-7f3a", "+989121234567", "canary-tenant.example.ir"}

func hasCanary(s string) string {
	for _, c := range canaries {
		if strings.Contains(s, c) {
			return c
		}
	}
	return ""
}

// X9 for the real host of a restore: every program it starts answers with the canaries on its output and fails; no method's error or its
// output writer holds a canary, and no file in the ops directory does.
func TestCanariesStayOutOfTheErrorsAndOutputOfTheRealHost(t *testing.T) {
	ops := t.TempDir()
	var out bytes.Buffer
	run := &argRunner{do: func([]string) ([]byte, error) {
		return []byte(strings.Join(canaries, " ")), &hostops.ExitError{Name: "sh", Code: 1}
	}}
	live := &RealHost{Run: run, Script: "/x/host-backup.sh", PGData: filepath.Join(t.TempDir(), "data"), Ops: ops, PGUID: -1, Out: &out,
		Drain: func(context.Context) error { return nil }, Lines: []catalog.Line{{N: 1, Kind: catalog.KindBase, StartTime: "2026-12-01T10:00:00Z"}}}
	sc := live.ForScratch()
	chrig := live.ForRehearsal()
	chrig.Secrets.ReleaseDir = repoRelease
	chrig.ImageOf = func(context.Context, string) (string, error) { return "ctrlz/" + "clickhouse" + ":2.0.0", nil }
	chrig.RehearsalDir = t.TempDir()
	if err := os.MkdirAll(sc.PGData, 0o750); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	calls := map[string]func() (string, error){
		"StopServices":     func() (string, error) { return "", live.StopServices(ctx) },
		"DrainWAL":         func() (string, error) { return "", live.DrainWAL(ctx) },
		"StartServices":    func() (string, error) { return "", live.StartServices(ctx) },
		"Live":             func() (string, error) { return live.Live(ctx, "SELECT 1") },
		"ScratchRun":       func() (string, error) { return sc.ScratchRun(ctx, "SELECT 1") },
		"ScratchStart":     func() (string, error) { return "", sc.ScratchStart(ctx) },
		"ScratchStop":      func() (string, error) { return "", sc.ScratchStop(ctx) },
		"ScratchDump":      func() (string, error) { return sc.ScratchDump(ctx) },
		"ScratchAmcheck":   func() (string, error) { return "", sc.ScratchAmcheck(ctx) },
		"RehearsalStart":   func() (string, error) { return "", live.ForRehearsal().ScratchAmcheck(ctx) },
		"RehearsalCHStart": func() (string, error) { return "", chrig.RehearsalCHStart(ctx) },
		"RehearsalCHRun":   func() (string, error) { return chrig.RehearsalCHRun(ctx, "SELECT 1") },
		"RehearsalCHStop":  func() (string, error) { return "", chrig.RehearsalCHStop(ctx) },
		"LoadFile":         func() (string, error) { return "", live.LoadFile(ctx, filepath.Join(ops, "tenant-stage-aa.sql")) },
		"ReplayFacts":      func() (string, error) { _, err := live.ReplayFacts(ctx, State{BaseLine: 1}); return "", err },
		"RestoreOthers": func() (string, error) {
			return "", live.RestoreOthers(ctx, State{BaseLine: 1, Flags: []string{"clickhouse"}})
		},
		"RestoreOthersPurges": func() (string, error) { return "", live.RestoreOthers(ctx, State{BaseLine: 1}) },
	}
	for name, fn := range calls {
		got, err := fn()
		if c := hasCanary(got); c != "" {
			t.Errorf("%s returned the output of a failed program: %q", name, c)
		}
		if err != nil {
			if c := hasCanary(err.Error()); c != "" {
				t.Errorf("%s: the error holds %q: %v", name, c, err)
			}
		}
	}
	if c := hasCanary(out.String()); c != "" {
		t.Errorf("the output writer holds %q: %s", c, out.String())
	}
	_ = filepath.WalkDir(ops, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		f, oerr := os.Open(p)
		if oerr != nil {
			return nil
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		if c := hasCanary(string(b)); c != "" {
			t.Errorf("%s holds %q", filepath.Base(p), c)
		}
		return nil
	})
}
