package hostops

// The scratch of the dress rehearsal (p7-panel-convert 5.2): a database with a copy of every tenant's data, so it must never outlive
// the run that made it, whatever happens to the tool. Three things remove it. The run itself does, on every way out. A timer armed and
// read back before anything is made does after 20 minutes, and the service of that timer runs at boot too, for a host that went down
// in between. And the next `adopt` command that changes anything begins with it (RemoveAdoptScratch).
//
// The docker calls are verbs of host-adopt.sh, each with a time limit of its own: a killed tool does not end a docker client, the limit
// does.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/adoptscript"
)

const (
	// AdoptScratchService removes the scratch and AdoptScratchTimer starts it.
	AdoptScratchService = "ctrlz-adopt-scratch.service"
	AdoptScratchTimer   = "ctrlz-adopt-scratch.timer"

	adoptScratchLife = 20 * time.Minute
	// adoptScratchWork is the longest the tool works on a scratch after its timer is armed. It is below the life of the timer, so no
	// step of a rehearsal can make something after the timer has done its work and leave it with nothing to remove it.
	adoptScratchWork = 17 * time.Minute
)

// renderAdoptScratchService is the unit that removes a scratch. script is the copy of host-adopt.sh it runs: the unit must not need
// the tool, which `prepare` does not install. A removal that fails, with Docker down, is tried again.
func renderAdoptScratchService(script string) string {
	return `# Removes the scratch database of a rehearsal of ctrlz adopt prepare (P7 panel conversion 5.2): it holds a copy of every tenant's data.
# The timer of the same name starts it 20 minutes after it was armed, and a boot starts it too.
[Unit]
Description=Ctrl Z panel adopt: remove the scratch database of a rehearsal
After=docker.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/bin/sh ` + script + ` scratch-remove
TimeoutStartSec=300
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
`
}

// renderAdoptScratchTimer elapses at a point since boot: systemd counts a span from the start of the timer again at every
// daemon-reload, and anything on the host may reload while the timer waits (adoptdeadline.go).
func renderAdoptScratchTimer(at time.Duration) string {
	return `# The 20 minutes a scratch database of ctrlz adopt prepare may live (P7 panel conversion 5.2). The time is a point since boot, so a
# daemon-reload does not start it over. It is not enabled: after a reboot its service runs by itself.
[Unit]
Description=Ctrl Z panel adopt: the end of a rehearsal's scratch database

[Timer]
OnBootSec=` + strconv.FormatInt(int64(at/time.Second), 10) + `s
AccuracySec=1s
Unit=` + AdoptScratchService + `
`
}

// adoptScratch is what arming and removing need of the host.
type adoptScratch struct {
	guard AdoptGuard
}

func newAdoptScratch(run Runner, paths AdoptPaths, uptime func() (time.Duration, error)) adoptScratch {
	return adoptScratch{guard: AdoptGuard{Paths: paths, Run: run, uptime: uptime}}
}

func (p AdoptPaths) scratchScript() string { return filepath.Join(p.Work, adoptscript.Name) }

// verb runs one verb of host-adopt.sh with a limit, stdin on its standard input when it is not nil.
func (s adoptScratch) verb(ctx context.Context, limit time.Duration, stdin io.Reader, args ...string) (string, error) {
	return adoptVerb(ctx, s.guard.Run, limit, stdin, args...)
}

// adoptVerb is one call of the embedded script. The limit is above the ones inside the script: it only ends a shell that hangs.
func adoptVerb(ctx context.Context, run Runner, limit time.Duration, stdin io.Reader, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	argv := append([]string{"-c", string(adoptscript.Text()), adoptscript.Name}, args...)
	var out []byte
	var err error
	if stdin != nil {
		out, err = run.RunStdin(cctx, stdin, "sh", argv...)
	} else {
		out, err = run.Run(cctx, "sh", argv...)
	}
	if err != nil {
		return string(out), fmt.Errorf("host-adopt %s: %w", args[0], err)
	}
	return string(out), nil
}

// RemoveAdoptScratch removes what a rehearsal left: the containers with their volume, the directory in /run and the units of the
// timer. Every `adopt` command that changes something, and the way back, begin with it. The units go last and only when the rest is
// seen to be gone, so that a removal that fails is still tried by the timer's service.
func RemoveAdoptScratch(ctx context.Context, run Runner, paths AdoptPaths) error {
	return newAdoptScratch(run, paths, nil).remove(ctx)
}

func (s adoptScratch) remove(ctx context.Context) error {
	if _, err := s.verb(ctx, 5*time.Minute, nil, "scratch-remove"); err != nil {
		return err
	}
	return s.disarm(ctx)
}

// arm writes the script and the units, starts the timer for 20 minutes from now and reads it back. A second call starts the 20 minutes
// over.
func (s adoptScratch) arm(ctx context.Context) error {
	g := s.guard
	read := g.uptime
	if read == nil {
		read = func() (time.Duration, error) { return readUptime(uptimeFile) }
	}
	now, err := read()
	if err != nil {
		return fmt.Errorf("reading the time since boot: %w", err)
	}
	at := (now + adoptScratchLife + time.Second - 1).Truncate(time.Second)
	if err := g.makeDir("make the work directory", g.Paths.Work, 0o700); err != nil {
		return err
	}
	if err := g.makeDir("make the unit directory", g.Paths.SystemdDir, 0o755); err != nil {
		return err
	}
	script := g.Paths.scratchScript()
	// The unit runs the script, so it is there before the unit is.
	for _, f := range []struct {
		file string
		text []byte
		mode os.FileMode
	}{
		{script, adoptscript.Text(), 0o700},
		{g.Paths.unit(AdoptScratchService), []byte(renderAdoptScratchService(script)), 0o644},
		{g.Paths.unit(AdoptScratchTimer), []byte(renderAdoptScratchTimer(at)), 0o644},
	} {
		if err := g.writeFile("write "+filepath.Base(f.file), f.file, f.text, f.mode, nil); err != nil {
			return err
		}
	}
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", AdoptScratchService}, // for boot; enabling starts nothing
		{"restart", AdoptScratchTimer},
	} {
		if _, err := g.call(ctx, args[0], "systemctl", args...); err != nil {
			return fmt.Errorf("systemctl %s failed: %w", strings.Join(args, " "), err)
		}
	}
	return s.armed(ctx, at)
}

// armed is nil when the service is enabled and the timer waits for at.
func (s adoptScratch) armed(ctx context.Context, at time.Duration) error {
	g := s.guard
	out, err := g.call(ctx, "read the service", "systemctl", "is-enabled", AdoptScratchService)
	if err != nil || strings.TrimSpace(string(out)) != "enabled" {
		return errors.New("the service that removes the scratch is not enabled for boot")
	}
	out, err = g.call(ctx, "read the timer", "systemctl", "show", AdoptScratchTimer,
		"--property=ActiveState", "--property=SubState", "--property=NextElapseUSecMonotonic")
	if err != nil {
		return fmt.Errorf("the timer can not be read: %w", err)
	}
	p := unitProperties(out)
	next, ok := parseSpan(p["NextElapseUSecMonotonic"])
	if p["ActiveState"] != "active" || p["SubState"] != "waiting" || !ok || (next-at).Abs() >= time.Second {
		return errors.New("the timer that removes the scratch does not wait for its time")
	}
	return nil
}

// disarm stops the timer and takes the units and the script away. It does nothing on a host that has none, and it may be cut anywhere
// and run again.
func (s adoptScratch) disarm(ctx context.Context) error {
	g := s.guard
	timer, err := present(g.Paths.unit(AdoptScratchTimer))
	if err != nil {
		return err
	}
	service, err := present(g.Paths.unit(AdoptScratchService))
	if err != nil {
		return err
	}
	if timer || service {
		// systemd may not have read a unit that was written by a run that was cut before its reload.
		if _, err := g.call(ctx, "reload before the stop", "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %w", err)
		}
		if timer {
			if _, err := g.call(ctx, "stop the timer", "systemctl", "stop", AdoptScratchTimer); err != nil {
				return fmt.Errorf("the timer was not stopped: %w", err)
			}
		}
		if service {
			// A removal that failed waits for its next try (Restart=on-failure), and neither `disable` nor a reload ends that wait:
			// left alone it would run into the next rehearsal and take its scratch away. `stop` ends the wait and a running try.
			if _, err := g.call(ctx, "stop the service", "systemctl", "stop", AdoptScratchService); err != nil {
				return fmt.Errorf("the service was not stopped: %w", err)
			}
			if _, err := g.call(ctx, "disable the service", "systemctl", "disable", AdoptScratchService); err != nil {
				return fmt.Errorf("the service was not disabled: %w", err)
			}
			// A failed try of the removal would stay in the failed units, which `check` refuses. The command fails for a unit
			// that has not failed, which is the usual case.
			_, _ = g.call(ctx, "forget a failed try", "systemctl", "reset-failed", AdoptScratchService)
		}
		for _, file := range []string{g.Paths.unit(AdoptScratchTimer), g.Paths.unit(AdoptScratchService)} {
			if err := g.removeFile("remove "+filepath.Base(file), file); err != nil {
				return err
			}
		}
		if _, err := g.call(ctx, "reload without the units", "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("systemctl daemon-reload failed: %w", err)
		}
	}
	// The script is looked for on its own: a cut run may have written it and no unit.
	if there, err := present(g.Paths.scratchScript()); err != nil || !there {
		return err
	}
	return g.removeFile("remove the script", g.Paths.scratchScript())
}
