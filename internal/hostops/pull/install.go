package pull

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// The units of `backup pull --install` (p7-admin-ops 9.5). They are made here and are not files of deploy/host/units: those are the
// panel host's, which install and upgrade enable there, and these belong to the other machine, with its own server name and paths.
const (
	ServiceName = "ctrlz-backup-pull.service"
	TimerName   = "ctrlz-backup-pull.timer"
)

// InstallPaths are the places Install reads and writes on the pull machine.
type InstallPaths struct {
	Self        string // the running binary, copied to Tool
	Tool        string // where the unit finds it
	UnitDir     string // the directory of the units
	PanelMarker string // a file whose presence says that this is the panel server
}

// DefaultInstallPaths are the real places.
func DefaultInstallPaths() InstallPaths {
	return InstallPaths{Self: "/proc/self/exe", Tool: "/usr/local/sbin/ctrlz", UnitDir: "/etc/systemd/system", PanelMarker: "/etc/ctrlz/compose.env"}
}

// Schedule is the arguments of the pull the timer runs.
type Schedule struct {
	From, Dir, VerifyKey, Key, KnownHosts string
}

// execStart is the command line of the unit. Every part is held to the alphabet the transport takes (remote.go), which has no space,
// quote, `%` or `$`: nothing of it is read by systemd as anything but itself.
func (s Schedule) execStart(tool string) (string, error) {
	if !hostRe.MatchString(s.From) || strings.HasPrefix(s.From, "-") {
		return "", errors.New("pull: the server name is not a host name or an address")
	}
	for _, p := range []string{tool, s.Dir, s.VerifyKey, s.Key, s.KnownHosts} {
		if !pathRe.MatchString(p) {
			return "", errors.New("pull: --dir, --verify-key, --key and --known-hosts must be absolute paths of plain names: the timer runs from /")
		}
	}
	return strings.Join([]string{tool, "backup", "pull", "--from", s.From, "--dir", s.Dir, "--verify-key", s.VerifyKey, "--key", s.Key,
		"--known-hosts", s.KnownHosts}, " "), nil
}

func serviceUnit(execStart string) string {
	return `# Written by "ctrlz backup pull --install" on the off-site machine (p7-admin-ops 9.5). Run it again to change an argument.
[Unit]
Description=Ctrl Z backup: pull the off-site copy
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=` + execStart + "\n"
}

const timerUnit = `# Written by "ctrlz backup pull --install" on the off-site machine (p7-admin-ops 9.5).
[Unit]
Description=Ctrl Z backup: pull the off-site copy, every 10 minutes

[Timer]
OnCalendar=*:0/10
Persistent=true
Unit=` + ServiceName + `

[Install]
WantedBy=timers.target
`

// Install copies the running tool to its fixed place, writes the service and its timer, and enables the timer, so the pull goes on
// after the shell that asked for it and after a reboot. It refuses the panel server: a copy on the same disk as the repository is no
// off-site copy, and the tool there is the release's, which this would replace.
func Install(ctx context.Context, run hostops.Runner, p InstallPaths, s Schedule) error {
	if _, err := os.Lstat(p.PanelMarker); err == nil {
		return errors.New("pull: this is the panel server; the off-site copy is installed on a second machine")
	}
	line, err := s.execStart(p.Tool)
	if err != nil {
		return err
	}
	tool, err := os.ReadFile(p.Self)
	if err != nil {
		return fmt.Errorf("pull: reading the running tool: %w", err)
	}
	for _, f := range []struct {
		path string
		data []byte
		mode fs.FileMode
	}{
		{p.Tool, tool, 0o755},
		{filepath.Join(p.UnitDir, ServiceName), []byte(serviceUnit(line)), 0o644},
		{filepath.Join(p.UnitDir, TimerName), []byte(timerUnit), 0o644},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		if err := hostops.WriteAtomic(filepath.Dir(f.path), filepath.Base(f.path), f.data, f.mode, nil); err != nil {
			return fmt.Errorf("pull: writing %s: %w", filepath.Base(f.path), err)
		}
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", TimerName}} {
		if _, err := run.Run(ctx, "systemctl", args...); err != nil {
			return fmt.Errorf("pull: systemctl %s failed", args[0])
		}
	}
	return nil
}
