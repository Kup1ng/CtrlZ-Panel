package hostcli

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The real host's version switch is hostops.SwitchReleaseForRestore with the root of trust in the tree, the restore's own one-off spooling recorder and the
// restore's run id (C3's report for the join), so the panel class row of T-360 follows the switch (F1) and a resume sends the same row. The check never
// records. Mutation: a wiring that leaves Rec or RunID out, or builds the tree without the root, fails here; the old code had no wiring at all.
func TestTheRealHostSwitchesWithTheRootTheRestoreRecorderAndTheRunID(t *testing.T) {
	e, ops := restoreEnv(t)
	root := &signv1.Root{Version: 3}
	var sw, chk []hostops.RestoreSwitch
	d := ReleaseDeps{
		Tree: func() (hostops.ReleaseTree, error) {
			return hostops.ReleaseTree{Opt: "/o", Trust: "/t", Root: root}, nil
		},
		Check:  func(in hostops.RestoreSwitch) error { chk = append(chk, in); return nil },
		Switch: func(_ context.Context, in hostops.RestoreSwitch) error { sw = append(sw, in); return nil },
	}
	rh := &restore.RealHost{}
	wireReleaseSeams(rh, e, d, e.Backup)
	req := restore.ReleaseSwitch{Release: "1.2.0", BaseRelease: "1.0.0", RunID: "run-1"}
	if err := rh.CheckRelease(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if err := rh.SwitchRelease(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if len(chk) != 1 || chk[0].Rec != nil || chk[0].RunID != "" || chk[0].Release != "1.2.0" || chk[0].BaseRelease != "1.0.0" || chk[0].Tree.Root != root {
		t.Fatalf("check: %+v", chk)
	}
	if len(sw) != 1 {
		t.Fatalf("switch: %+v", sw)
	}
	in := sw[0]
	rec, ok := in.Rec.(backup.AdminRecorder)
	if in.Tree.Root != root || in.Release != "1.2.0" || in.BaseRelease != "1.0.0" || in.RunID != "run-1" || in.AllowUnknownBase || in.Compose == nil {
		t.Errorf("switch: %+v", in)
	}
	if !ok || !rec.Oneoff || rec.Pending != filepath.Join(ops, "pending") {
		t.Errorf("the recorder is %#v, not the restore's one-off spooling recorder", in.Rec)
	}
}

// With no readable root of trust the switch and its check are refused before hostops is asked: a tree with no root refuses every kept release, and the restore
// must not be a way round that. Nothing is called.
func TestWithNoRootOfTrustTheSwitchAndItsCheckAreRefused(t *testing.T) {
	e, _ := restoreEnv(t)
	e.TrustDir = t.TempDir()
	called := false
	d := ReleaseDeps{
		Check:  func(hostops.RestoreSwitch) error { called = true; return nil },
		Switch: func(context.Context, hostops.RestoreSwitch) error { called = true; return nil },
	}
	rh := &restore.RealHost{}
	wireReleaseSeams(rh, e, d, e.Backup)
	req := restore.ReleaseSwitch{Release: "1.2.0", BaseRelease: "1.0.0", RunID: "run-1"}
	if err := rh.CheckRelease(context.Background(), req); err == nil || !strings.Contains(err.Error(), "root of trust") {
		t.Errorf("check: %v", err)
	}
	if err := rh.SwitchRelease(context.Background(), req); err == nil || !strings.Contains(err.Error(), "root of trust") {
		t.Errorf("switch: %v", err)
	}
	if called {
		t.Error("hostops was asked with no root")
	}
}

// A refusal of hostops comes out of the real host's seam unchanged, so the command prints its words and errors.Is still names it.
func TestTheRefusalOfTheSwitchReachesTheCaller(t *testing.T) {
	e, _ := restoreEnv(t)
	d := ReleaseDeps{
		Tree:  func() (hostops.ReleaseTree, error) { return hostops.ReleaseTree{}, nil },
		Check: func(hostops.RestoreSwitch) error { return hostops.ErrReleaseOlderThanBase },
	}
	rh := &restore.RealHost{}
	wireReleaseSeams(rh, e, d, e.Backup)
	if err := rh.CheckRelease(context.Background(), restore.ReleaseSwitch{Release: "1.2.0"}); !errors.Is(err, hostops.ErrReleaseOlderThanBase) {
		t.Fatalf("got %v", err)
	}
}

// A zero RealHost has no switch wired, and `--release` is refused with ErrNotBuilt and the flag's name: a restore never runs under a release it did not move to.
func TestAHostWithNothingWiredRefusesRelease(t *testing.T) {
	rh := &restore.RealHost{}
	if err := rh.SwitchRelease(context.Background(), restore.ReleaseSwitch{Release: "1.2.0"}); !errors.Is(err, restore.ErrNotBuilt) {
		t.Fatalf("got %v", err)
	}
	if err := rh.CheckRelease(context.Background(), restore.ReleaseSwitch{Release: "1.2.0"}); !errors.Is(err, restore.ErrNotBuilt) {
		t.Fatalf("got %v", err)
	}
}
