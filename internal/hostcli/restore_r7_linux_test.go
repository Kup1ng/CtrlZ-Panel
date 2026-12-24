//go:build linux

package hostcli

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
)

// Linux only: the two commands take the host lock, which needs Linux. Runs on GitHub.

// TestAnchorStopsTenantAndRehearseAtTheAnchor (R6-4): `restore tenant` and `restore rehearse` verify with the anchor, and the lines they build their plan from end at
// it. A head line signed after the anchor (a thief's) is not among the lines and does not move the newest time of the plan. Mutation: passing nil to Verify in either
// command gives three lines and a newest time an hour later.
func TestAnchorStopsTenantAndRehearseAtTheAnchor(t *testing.T) {
	e, _ := restoreEnv(t)
	e.Now = func() time.Time { return r7Now }
	c := newR7Chain(t, e.Backup.Paths.Repo)
	c.head()
	to := c.walAt.Add(-30 * time.Second).Format(catalog.TimeLayout)

	var gotLines int
	var gotNewest time.Time
	d := RestoreDeps{
		Identities: func(string, io.Reader) ([]age.Identity, error) { return nil, nil },
		TenantHost: func(_ *restore.RealHost, _ restore.Config, p restore.Plan, lines []catalog.Line, _ backup.AdminRecorder) tenant.Host {
			gotLines, gotNewest = len(lines), p.Newest
			return failTenantHost{}
		},
		Rehearse: RehearseDeps{
			VerifyRelease: func(Env, string, string) (string, error) { return "1.0.0", nil },
			Installed:     func(Env) string { return "1.0.0" },
			Rig: func(_ *restore.RealHost, _ restore.Config, p restore.Plan, lines []catalog.Line, _ time.Time) rehearse.Rig {
				gotLines, gotNewest = len(lines), p.Newest
				return failRig{}
			},
		},
	}
	check := func(what string) {
		t.Helper()
		if gotLines != 2 || !gotNewest.Equal(c.walAt) {
			t.Errorf("%s: plan made from %d lines, newest %s (the owner's chain has 2, newest %s)", what, gotLines, gotNewest.Format(catalog.TimeLayout), c.walAt.Format(catalog.TimeLayout))
		}
	}
	// --accept-no-sign-in is in the line so that a flag the command does not know would end it before a host is made.
	runRestoreCLI(t, e, d, "tenant", "--tenant", uuid.NewString(), "--to", to, "--last", c.anchor, "--verify-key", c.vk, "--dry-run", "--accept-no-sign-in")
	check("restore tenant")
	gotLines, gotNewest = 0, time.Time{}
	runRestoreCLI(t, e, d, "rehearse", "--release", "f", "--root-hash", "h", "--here", "--to", to, "--last", c.anchor, "--verify-key", c.vk)
	check("restore rehearse")
}

type failTenantHost struct{ tenant.Host }

func (failTenantHost) Live(context.Context, string) (string, error) {
	return "", errors.New("the test stops here")
}

type failRig struct{}

func (failRig) Check(context.Context, int) (map[string]int, error) {
	return nil, errors.New("the test stops here")
}
func (failRig) Cleanup(context.Context) error { return nil }
