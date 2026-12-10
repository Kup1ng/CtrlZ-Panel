package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
)

// HostPaths are the places ApplyHost writes (p6-ops 9.1, 9.3 step 4).
type HostPaths struct {
	Tool         string // /usr/local/sbin/ctrlz
	SystemdDir   string // /etc/systemd/system
	FallbackFile string // /usr/local/lib/ctrlz/firewall-fallback.nft
	StateDir     string // /var/lib/ctrlz-host
}

// DefaultHostPaths are the real places.
func DefaultHostPaths() HostPaths {
	return HostPaths{Tool: "/usr/local/sbin/ctrlz", SystemdDir: "/etc/systemd/system", FallbackFile: "/usr/local/lib/ctrlz/firewall-fallback.nft", StateDir: "/var/lib/ctrlz-host"}
}

var unitNameRe = regexp.MustCompile(`^(docker\.service\.d/)?ctrlz-[a-z0-9-]+\.(service|timer|path|conf)$`)

// unitsFile remembers what ApplyHost wrote, so a second install over an older release removes the units that release no longer has
// and nothing else: a unit an operator or a stopgap wrote by hand is not ours to remove.
const unitsFile = "units.json"

// ApplyHostInput is what a release gives: the directory host/ of an unpacked release (the tool beside units/).
type ApplyHostInput struct {
	HostDir string
	Paths   HostPaths
	Run     Runner
	// Panel is false for `install --restore`: ctrlz-panel.service is written and left disabled, since P7 9.6 enables it after the
	// grants are checked against the restored keys.
	Panel bool
}

// ApplyHost is the one writer of the tool, the units and the fallback file (p6-ops 9.1; P7 extends it). It writes the tool to
// /usr/local/sbin/ctrlz, each file of host/units/ under its path below /etc/systemd/system, the fallback file from the bytes the
// tool embeds, removes the units an earlier ApplyHost wrote that this release lacks, reloads systemd and enables what 9.3 step 4
// names. Every file is written as a render is, so a stop at any point leaves old files or new ones and never half of one.
func ApplyHost(ctx context.Context, in ApplyHostInput) error {
	units, err := readUnits(filepath.Join(in.HostDir, "units"))
	if err != nil {
		return err
	}
	tool, err := os.ReadFile(filepath.Join(in.HostDir, "ctrlz"))
	if err != nil {
		return fmt.Errorf("the release's host tool: %w", err)
	}
	if err := mkdirWrite(in.Paths.Tool, tool, 0o755); err != nil {
		return fmt.Errorf("writing the host tool: %w", err)
	}
	if err := mkdirWrite(in.Paths.FallbackFile, []byte(Fallback()), 0o644); err != nil {
		return fmt.Errorf("writing the fallback file: %w", err)
	}
	names := make([]string, 0, len(units))
	for n := range units {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := mkdirWrite(filepath.Join(in.Paths.SystemdDir, filepath.FromSlash(n)), units[n], 0o644); err != nil {
			return fmt.Errorf("writing unit %s: %w", n, err)
		}
	}
	if err := removeOldUnits(in.Paths, units); err != nil {
		return err
	}
	if err := writeUnitsList(in.Paths.StateDir, names); err != nil {
		return err
	}
	if _, err := in.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return errors.New("systemctl daemon-reload failed")
	}
	for _, u := range enableUnits(units, in.Panel) {
		args := []string{"enable", u}
		if startNow(u) {
			args = []string{"enable", "--now", u}
		}
		if _, err := in.Run.Run(ctx, "systemctl", args...); err != nil {
			return fmt.Errorf("systemctl enable %s failed", u)
		}
	}
	return nil
}

// startNow names the units that must also run on this boot of an installed host. The cert-apply timer is one: nothing else starts
// it, so `enable` alone left a renewed certificate unapplied until the next reboot and cert_apply_late raised on every fresh install
// (O10-r1-2 of round 1). The firewall path and timer are started by the firewall run (applyRun.units), the stack by compose, and
// ctrlz-panel.service by P7 9.6 after its checks, so none of them is started here.
func startNow(unit string) bool { return unit == "ctrlz-cert-apply.timer" }

// enableUnits are the units of 9.3 step 4 that are enabled: the boot and run units of the firewall, the timers, the path unit, and
// ctrlz-panel.service unless this is a restore. A unit the release lacks is skipped (`ctrlz-release` fails a release without P6's).
func enableUnits(units map[string][]byte, panel bool) []string {
	var out []string
	for _, u := range []string{"ctrlz-firewall-boot.service", "ctrlz-firewall.service", "ctrlz-firewall.timer", "ctrlz-firewall.path", "ctrlz-cert-apply.timer", "ctrlz-panel.service"} {
		if u == "ctrlz-panel.service" && !panel {
			continue
		}
		if _, ok := units[u]; ok {
			out = append(out, u)
		}
	}
	return out
}

func mkdirWrite(p string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if cur, err := os.ReadFile(p); err == nil && string(cur) == string(data) {
		if st, err := os.Stat(p); err == nil && st.Mode().Perm() == mode {
			return nil
		}
	}
	return WriteAtomic(filepath.Dir(p), filepath.Base(p), data, mode, nil)
}

// readUnits reads host/units/ as unit name (a slash path below /etc/systemd/system) to bytes. A link, a directory that is not
// docker.service.d and any name the pattern does not allow is refused.
func readUnits(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != dir && d.Name() != "docker.service.d" {
				return fmt.Errorf("host/units holds a directory other than docker.service.d")
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("host/units holds a file that is not regular: %s", d.Name())
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if !unitNameRe.MatchString(name) {
			return fmt.Errorf("host/units holds a name that is not a ctrlz unit: %s", name)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if len(b) > 64<<10 {
			return fmt.Errorf("unit %s is over 64 KiB", name)
		}
		out[name] = b
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("host/units holds no unit")
	}
	return out, nil
}

func removeOldUnits(p HostPaths, keep map[string][]byte) error {
	b, err := os.ReadFile(filepath.Join(p.StateDir, unitsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var old []string
	if json.Unmarshal(b, &old) != nil {
		return nil // a list that does not parse removes nothing
	}
	for _, n := range old {
		if _, ok := keep[n]; ok || !unitNameRe.MatchString(n) || path.Clean(n) != n {
			continue
		}
		if err := os.Remove(filepath.Join(p.SystemdDir, filepath.FromSlash(n))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func writeUnitsList(stateDir string, names []string) error {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(names)
	if err != nil {
		return err
	}
	return WriteAtomic(stateDir, unitsFile, b, 0o644, nil)
}

// UnitNameOK reports whether name is one ApplyHost writes (a slash path below /etc/systemd/system).
func UnitNameOK(name string) bool { return unitNameRe.MatchString(name) }
