package hostops

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// X9 of 13.2: a canary put where a secret, a phone number or a domain could be reaches no output, no record, no audit note and no file of
// `ctrlz upgrade`, `ctrlz rollback`, `ctrlz upgrade --abandon` and `ctrlz os upgrade`, through any failure of a program they start. The seams
// here have the shape of the real ones (internal/hostexec: an *ExitError that holds the program's name and code and never its output; the
// recorder of internal/hostops/backup: "ops-record failed (code)"), and what a program prints on stdout is the canary, which the code must
// read when it needs to and never repeat.
// Mutation: printing the output of a program (a `%s` of the bytes of Run), or putting an error text of a seam in a record, fails one of them.
//
// What this does not prove (F6 of W22 C3): the engine's own wrapping is not exercised with a seam whose error text carries output. The engine
// prints a seam error with %v, so a future seam that put a program's output into its error would be printed verbatim, and no row here would
// catch it. The guard is the contract of the seams, not a filter in the engine: internal/hostexec returns an *ExitError of name and code
// only, and the recorder returns "ops-record failed (code)". A seam that broke it would be a change of those two, which are defined there;
// a new seam must keep the contract, and the test of that belongs with the seam. The spec says the same under X9 (10.9 as-built 16(f)).
const canary = "CANARY-9d41c0e7-+98912345678-secret.example.ir"

// canaryProgram is a program that fails and prints the canary on standard output.
func canaryProgram(name string) ([]byte, error) {
	return []byte(canary + "\n" + canary), &ExitError{Name: name, Code: 3}
}

type canaryRunner struct{}

func (canaryRunner) Run(_ context.Context, name string, _ ...string) ([]byte, error) {
	return canaryProgram(name)
}

func (canaryRunner) RunStdin(_ context.Context, _ io.Reader, name string, _ ...string) ([]byte, error) {
	return canaryProgram(name)
}

type canaryComposer struct{}

func (canaryComposer) Do(_ context.Context, verb string, _ ...string) ([]byte, error) {
	return canaryProgram(verb)
}

// canaryRec records through a failing admin container, as backup.AdminRecorder does: its errors name the code of the verb and nothing else.
type canaryRec struct{ pending []byte }

func (c *canaryRec) Record(_ context.Context, rec opsrec.Record) error {
	b, _ := json.Marshal(rec)
	c.pending = append(c.pending, b...)
	_, err := canaryRunner{}.RunStdin(context.Background(), bytes.NewReader(b), "sh")
	return fmt.Errorf("backup: ops-record failed (%d)", ExitCode(err))
}

func (c *canaryRec) NoteErr(_ context.Context, event string, fields map[string]string) error {
	b, _ := json.Marshal(fields)
	c.pending = append(c.pending, []byte(event)...)
	c.pending = append(c.pending, b...)
	_, err := canaryRunner{}.Run(context.Background(), "sh")
	return fmt.Errorf("backup: audit-note failed (%d)", ExitCode(err))
}

// filesText is everything under dirs, so a canary written to any file shows.
func filesText(t *testing.T, dirs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				if c, rerr := os.ReadFile(p); rerr == nil && len(c) < 1<<20 {
					b.WriteString(p)
					b.Write(c)
				}
			}
			return nil
		})
	}
	return b.String()
}

// noCanary says the canary is in none of the places a run leaves anything.
func noCanary(t *testing.T, what string, k *upKit, extra ...string) {
	t.Helper()
	runs, _ := json.Marshal(k.rec.runs)
	notes, _ := json.Marshal(k.rec.fields)
	all := map[string]string{
		"the output": k.out.String(), "the records": string(runs), "the audit notes": string(notes), "the call log": strings.Join(k.log, "\n"),
		"the files": filesText(t, k.state, k.env.Paths.StateDir, k.tk.tree.Trust),
	}
	for i, e := range extra {
		all[fmt.Sprint("extra ", i)] = e
	}
	for place, text := range all {
		if strings.Contains(text, canary) || strings.Contains(text, "secret.example") {
			t.Errorf("%s: the canary is in %s: %q", what, place, text)
		}
	}
}

func TestUpgradeFailuresLeaveNoCanary(t *testing.T) {
	fail := &ExitError{Name: "sh", Code: 3}
	for name, mut := range map[string]func(*upKit){
		"the admin container cannot list the nodes": func(k *upKit) { k.env.Admin = ComposeNodeAdmin{Compose: canaryComposer{}} },
		"the listing of the nodes is not JSON": func(k *upKit) {
			k.env.Admin = ComposeNodeAdmin{Compose: staticComposer(canary)}
		},
		"a backup fails": func(k *upKit) {
			k.backupFail = map[opsrec.Kind]error{opsrec.KindClickHouse: fmt.Errorf("backup run clickhouse ended with %d", 3)}
		},
		"no backup is ready": func(k *upKit) {
			k.env.BackupReady = func(context.Context) error { return fmt.Errorf("the backup holds no base object yet") }
		},
		"images cannot be read":   func(k *upKit) { k.env.Compose = canaryComposer{} },
		"ApplyHost fails":         func(k *upKit) { k.env.ApplyHost = func(context.Context, ApplyHostInput) error { return fail } },
		"gen-secrets fails":       func(k *upKit) { k.env.Run = canaryRunner{} },
		"the stack fails":         func(k *upKit) { k.env.Script = UpgradeScript{Run: canaryRunner{}, Dir: k.env.Paths.StateDir} },
		"the records are refused": func(k *upKit) { k.env.Rec = &canaryRec{} },
		"the database cannot be read": func(k *upKit) {
			k.env.PSQL = func(context.Context, string) (string, error) { return canary, fail }
		},
		"every probe of the end test fails": func(k *upKit) {
			k.readyFails = func(string) bool { return true }
			k.env.Health.GET = func(context.Context, string) (int, error) { return 0, fail }
			k.env.Health.LeaseLive = func(context.Context) (bool, error) { return false, fail }
			k.env.Health.HubSPKI = func(context.Context) ([]byte, error) { return nil, fail }
		},
	} {
		k := newUpKit(t)
		if err := os.WriteFile(filepath.Join(k.env.SecretsDir, "kek_root"), []byte(canary), 0o600); err != nil {
			t.Fatal(err)
		}
		mut(k)
		rec, _ := k.env.Rec.(*canaryRec)
		code := k.upgrade(UpgradeConfig{})
		if code == UpgradeOK && name != "the records are refused" && name != "the database cannot be read" {
			t.Errorf("%s: the run went through", name)
		}
		var kept []string
		if rec != nil {
			kept = append(kept, string(rec.pending))
		}
		noCanary(t, name, k, kept...)
		// The command that follows a failure reads the same state: a rollback and an abandon print nothing of it either.
		k.out.Reset()
		Rollback(context.Background(), RollbackConfig{}, k.env)
		AbandonUpgrade(context.Background(), k.env)
		noCanary(t, name+", then rollback and abandon", k)
	}
}

// A rollback and an abandon through every failing seam: after a good upgrade, the programs of the way back fail and print the canary.
func TestRollbackAndAbandonFailuresLeaveNoCanary(t *testing.T) {
	for name, mut := range map[string]func(*upKit){
		"the stack of the old release fails": func(k *upKit) { k.env.Script = UpgradeScript{Run: canaryRunner{}, Dir: k.env.Paths.StateDir} },
		"the images are not readable":        func(k *upKit) { k.env.Compose = canaryComposer{} },
		"the floor cannot be read": func(k *upKit) {
			k.env.PSQL = func(context.Context, string) (string, error) { return canary, &ExitError{Name: "sh", Code: 3} }
		},
		"the records and notes are refused": func(k *upKit) { k.env.Rec = &canaryRec{} },
	} {
		k := newUpKit(t)
		if code := k.upgrade(UpgradeConfig{}); code != UpgradeOK {
			t.Fatalf("the upgrade: %d\n%s", code, k.out)
		}
		k.out.Reset()
		mut(k)
		rec, _ := k.env.Rec.(*canaryRec)
		Rollback(context.Background(), RollbackConfig{}, k.env)
		AbandonUpgrade(context.Background(), k.env)
		var kept []string
		if rec != nil {
			kept = append(kept, string(rec.pending))
		}
		noCanary(t, name, k, kept...)
	}
}

// ctrlz os upgrade: the script prints the canary and fails, the recorder's admin container fails, and the host files of the run hold none.
func TestOSUpgradeFailuresLeaveNoCanary(t *testing.T) {
	for name, c := range map[string]struct {
		run  Runner
		rec  UpgradeRecorder
		okay bool
	}{
		"the script fails":                        {run: canaryRunner{}, rec: &fakeRec{}},
		"the script is good, the note fails":      {run: &shRunner{out: canary + "\nctrlz-install: reboot_required\n"}, rec: &canaryRec{}, okay: true},
		"the script fails and so does the record": {run: canaryRunner{}, rec: &canaryRec{}},
	} {
		o := newOSKit(t, 0)
		arch, _ := o.archive(t, osSet(t), 2*time.Hour)
		cfg := o.cfg(arch)
		cfg.Run, cfg.Rec = c.run, c.rec
		res, err := OSUpgrade(context.Background(), cfg)
		if (err == nil) != c.okay {
			t.Errorf("%s: result %+v, err %v", name, res, err)
		}
		text := o.out.String() + filesText(t, o.state, o.trust)
		if err != nil {
			text += err.Error()
		}
		if r, ok := c.rec.(*canaryRec); ok {
			text += string(r.pending)
		}
		if r, ok := c.rec.(*fakeRec); ok {
			b, _ := json.Marshal(r.runs)
			text += string(b)
		}
		if strings.Contains(text, canary) || strings.Contains(text, "secret.example") {
			t.Errorf("%s: the canary is in %q", name, text)
		}
	}
}
