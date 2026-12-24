package restore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// TestKeyLinesCountSurvivesAKillBeforeTheStepIsSaved (9.12, C1R-r5): a run that put a line back and was killed before step 8 was saved is done again; the second
// run finds the line in place, and the count of the signed audit row must still be the one line. A kill between the ledger entry and the putting is the same.
// Mutation: dropping the ledger (counting only what this run put) gives 0 on the second run.
func TestKeyLinesCountSurvivesAKillBeforeTheStepIsSaved(t *testing.T) {
	r := newSecretsRig(t)
	r.h.Ops = t.TempDir()
	wf(t, filepath.Join(r.cfg.Dir, "kek_user_totp"), keyText("user_totp", 2, 3), 0o644)
	r.h.Lines = []catalog.Line{{N: 2, Kind: catalog.KindSecrets}}
	r.cfg.OpenLine = func(context.Context, catalog.Line) (*SecretsSet, error) {
		return &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/kek_user_totp": []byte(keyText("user_totp", 1, 2))})}, nil
	}
	r.h.Secrets = r.cfg
	r.h.Run.(*scriptRunner).psql = func(s string) (string, error) {
		if !strings.Contains(s, "get_byte") {
			return "", nil
		}
		return "kn|user_totp|users.totp_secret_ct|1|4\n", nil
	}
	ctx := context.Background()
	n, err := r.h.restoreKeyLines(ctx, "run-a")
	if err != nil || n != 1 {
		t.Fatalf("first run: %d %v", n, err)
	}
	// The kill: the state was not saved, the run is done again.
	if n, err = r.h.restoreKeyLines(ctx, "run-a"); err != nil || n != 1 {
		t.Fatalf("second run lost the count: %d %v", n, err)
	}
	// Another run does not inherit it.
	if n, err = r.h.restoreKeyLines(ctx, "run-b"); err != nil || n != 0 {
		t.Fatalf("another run has the count: %d %v", n, err)
	}
	_ = os.Remove(filepath.Join(r.cfg.Dir, "kek_user_totp"))
	// A ledger entry whose line was never put (killed in between) is put now and counted once.
	wf(t, filepath.Join(r.cfg.Dir, "kek_user_totp"), keyText("user_totp", 2, 3), 0o644)
	if err := os.WriteFile(filepath.Join(r.h.Ops, KeyLedgerPrefix+"run-c"), []byte("user_totp 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err = r.h.restoreKeyLines(ctx, "run-c"); err != nil || n != 1 {
		t.Fatalf("a line written ahead and not put: %d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(r.h.Ops, KeyLedgerPrefix+"run-c")); strings.Count(string(b), "user_totp 1") != 1 {
		t.Errorf("the ledger holds the entry twice: %q", b)
	}
	if strings.Contains(r.out.String(), keyLineText(1)[2:]) {
		t.Error("a key line reached the output")
	}
}

// panelHost is the fake host of the run tests that also enables ctrlz-panel.service.
type panelHost struct {
	*fakeHost
	failEnable bool
}

func (h *panelHost) EnablePanelUnit(context.Context) error {
	if h.failEnable {
		return errors.New("boom enable")
	}
	return h.rec("enable-panel")
}

// TestStepTenEnablesThePanelUnitAfterTheServicesAndNeverOnAbort (9.6 step 10): install --restore leaves ctrlz-panel.service disabled; the restore enables it
// once the services are up, and a failed enabling leaves the restore open so the resume does it again. An abort starts the services and enables nothing.
// Mutation: enabling before `start`, or in StartServices (which abort uses), fails the order or the abort case.
func TestStepTenEnablesThePanelUnitAfterTheServicesAndNeverOnAbort(t *testing.T) {
	r := newRunRig(t)
	ph := &panelHost{fakeHost: r.host, failEnable: true}
	r.cfg.Host = ph
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.Run(ctx, p, r.lines); err == nil || !strings.Contains(err.Error(), "ctrlz-panel.service") {
		t.Fatalf("a failed enabling was swallowed: %v", err)
	}
	if !r.open(t) {
		t.Fatal("the restore closed with the unit disabled")
	}
	ph.failEnable = false
	r.host.calls = nil
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.host.calls, ",")
	if !strings.HasSuffix(got, "start,enable-panel") || strings.Count(got, "enable-panel") != 1 {
		t.Fatalf("calls %s", got)
	}

	// An abort before the data moved starts the services and does not enable the unit.
	a := newRunRig(t)
	ah := &panelHost{fakeHost: a.host}
	a.cfg.Host = ah
	if _, err := a.cfg.Start(ctx, a.in, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.cfg.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range a.host.calls {
		if c == "enable-panel" {
			t.Fatalf("an abort enabled the panel unit: %v", a.host.calls)
		}
	}
}

// TestEnablePanelUnitOnlyEnablesADisabledUnit: the word of `systemctl is-enabled` decides; a masked or missing unit is left and said, and an enabled one is not touched.
func TestEnablePanelUnitOnlyEnablesADisabledUnit(t *testing.T) {
	for state, want := range map[string]bool{"disabled": true, "enabled": false, "masked": false, "not-found": false, "static": false} {
		run := &sysctlRunner{state: state}
		var out strings.Builder
		h := &RealHost{Run: run, Out: &out}
		if err := h.EnablePanelUnit(context.Background()); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
		if run.enabled != want {
			t.Errorf("%s: enable ran = %v, want %v (%v)", state, run.enabled, want, run.calls)
		}
		if state == "masked" && !strings.Contains(out.String(), "masked") {
			t.Errorf("a masked unit was not said: %q", out.String())
		}
	}
}

type sysctlRunner struct {
	state   string
	enabled bool
	calls   []string
}

func (r *sysctlRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if name != "systemctl" {
		return nil, errors.New("only systemctl")
	}
	switch args[0] {
	case "is-enabled":
		return []byte(r.state + "\n"), errors.New("exit 1") // the word is printed, and the code is not 0 for a disabled unit
	case "enable":
		r.enabled = true
	}
	return nil, nil
}

func (r *sysctlRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}
