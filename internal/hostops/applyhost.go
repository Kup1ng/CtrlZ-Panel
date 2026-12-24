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
	"strings"
)

// HostPaths are the places ApplyHost writes (p6-ops 9.1, 9.3 step 4).
type HostPaths struct {
	Tool         string // /usr/local/sbin/ctrlz
	SystemdDir   string // /etc/systemd/system
	FallbackFile string // /usr/local/lib/ctrlz/firewall-fallback.nft
	StateDir     string // /var/lib/ctrlz-host
	// OpsDir is the state directory of p7-admin-ops 9.1, /var/lib/ctrlz-ops. The minute backup run takes its catalog lock there from
	// the first minute after an install, long before `backup init` would make it. Empty makes none (a test with no use for it).
	OpsDir string
}

// DefaultHostPaths are the real places.
func DefaultHostPaths() HostPaths {
	return HostPaths{Tool: "/usr/local/sbin/ctrlz", SystemdDir: "/etc/systemd/system", FallbackFile: "/usr/local/lib/ctrlz/firewall-fallback.nft", StateDir: "/var/lib/ctrlz-host",
		OpsDir: "/var/lib/ctrlz-ops"}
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
	// HoldTimers writes every timer but the firewall's without enabling or starting it: the window of `adopt` (P7 panel conversion 6.3
	// step 3). `enable` alone would start them at a boot in the middle of a run, on a panel that may go back. The finish of the run
	// applies the host again without it.
	HoldTimers bool

	owner ownerFunc // nil is ownerOf
}

// ApplyHost is the one writer of the tool, the units and the fallback file (p6-ops 9.1; P7 extends it). It writes the tool to
// /usr/local/sbin/ctrlz, each file of host/units/ under its path below /etc/systemd/system, the fallback file from the bytes the
// tool embeds, removes the units an earlier ApplyHost wrote that this release lacks, makes the state directory of the backups, reloads
// systemd and enables what 9.3 step 4 names and every timer of the release (p7-admin-ops 9.1). Every file is written as a render is, so a stop at any point leaves old files or new ones and never half of one.
func ApplyHost(ctx context.Context, in ApplyHostInput) error {
	units, err := readUnits(filepath.Join(in.HostDir, "units"))
	if err != nil {
		return err
	}
	tool, err := os.ReadFile(filepath.Join(in.HostDir, "ctrlz"))
	if err != nil {
		return fmt.Errorf("the release's host tool: %w", err)
	}
	if err := mkdirWriteBy(in.owner, in.Paths.Tool, tool, 0o755); err != nil {
		return fmt.Errorf("writing the host tool: %w", err)
	}
	if err := mkdirWriteBy(in.owner, in.Paths.FallbackFile, []byte(Fallback()), 0o644); err != nil {
		return fmt.Errorf("writing the fallback file: %w", err)
	}
	names := make([]string, 0, len(units))
	for n := range units {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := mkdirWriteBy(in.owner, filepath.Join(in.Paths.SystemdDir, filepath.FromSlash(n)), units[n], 0o644); err != nil {
			return fmt.Errorf("writing unit %s: %w", n, err)
		}
	}
	if err := removeOldUnits(in.Paths, units); err != nil {
		return err
	}
	if err := writeUnitsList(in.Paths.StateDir, names); err != nil {
		return err
	}
	if d := in.Paths.OpsDir; d != "" {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("making the state directory: %w", err)
		}
		// The chmod closes a directory that was there already, or that the umask of this run made narrower than asked.
		if err := os.Chmod(d, 0o700); err != nil {
			return fmt.Errorf("closing the state directory: %w", err)
		}
	}
	if _, err := in.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return errors.New("systemctl daemon-reload failed")
	}
	for _, u := range enableUnits(units, in.Panel) {
		if in.HoldTimers && heldTimer(u) {
			continue
		}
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

// heldTimer names the units that a held apply leaves off: the release's timers, but not the firewall's, which the run starts itself and
// the commit needs.
func heldTimer(unit string) bool {
	return strings.HasSuffix(unit, ".timer") && unit != "ctrlz-firewall.timer"
}

// startNow names the units that must also run on this boot of an installed host: every timer but the firewall's. Nothing else starts
// them, so `enable` alone left a renewed certificate unapplied until the next reboot and cert_apply_late raised on every fresh
// install (O10-r1-2 of round 1), and would leave an installed panel with no backup until then. The firewall path and timer are
// started by the firewall run (applyRun.units), the stack by compose, and ctrlz-panel.service by P7 9.6 after its checks, so none of
// them is started here.
func startNow(unit string) bool {
	return strings.HasSuffix(unit, ".timer") && unit != "ctrlz-firewall.timer"
}

// enableUnits are the units ApplyHost enables: the boot and run units of the firewall and the path unit of 9.3 step 4, every timer
// the release holds, and ctrlz-panel.service unless this is a restore. A unit the release lacks is skipped (`ctrlz-release` fails a
// release without one of release.RequiredUnits).
//
// The timers are read from the release and are no list of this binary, because `ctrlz upgrade` runs the ApplyHost of the tool that
// is in use over the files of the NEW release: with a list, a timer a newer release adds would be written and never enabled, and
// nothing would say so until its absence did.
func enableUnits(units map[string][]byte, panel bool) []string {
	names := []string{"ctrlz-firewall-boot.service", "ctrlz-firewall.service", "ctrlz-firewall.path"}
	timers := make([]string, 0, len(units))
	for n := range units {
		if strings.HasSuffix(n, ".timer") {
			timers = append(timers, n)
		}
	}
	sort.Strings(timers)
	names = append(names, timers...)
	if panel {
		names = append(names, "ctrlz-panel.service")
	}
	var out []string
	for _, u := range names {
		if _, ok := units[u]; ok {
			out = append(out, u)
		}
	}
	return out
}

// ownerFunc is ownerOf; a test is not root and gives its own.
type ownerFunc func(os.FileInfo) (uid, gid int, ok bool)

// fileKept says p already is what a write would make it: a plain file of root's with these bytes and this mode. The bytes alone
// are not enough for what root runs or loads. A read follows a link, so a tool linked to a staged copy stayed a link and stopped
// working when the copy was deleted, and a file an ordinary account owns (unpacked with its owner kept) stayed that account's to
// rewrite. A new write replaces a link and is root's.
func fileKept(owner ownerFunc, p string, data []byte, mode os.FileMode) bool {
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode().Perm() != mode || !holds(p, data) {
		return false
	}
	if owner == nil {
		owner = ownerOf
	}
	uid, _, ok := owner(fi)
	return ok && uid == 0
}

func mkdirWrite(p string, data []byte, mode os.FileMode) error {
	return mkdirWriteBy(ownerOf, p, data, mode)
}

func mkdirWriteBy(owner ownerFunc, p string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if fileKept(owner, p, data, mode) {
		return nil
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
