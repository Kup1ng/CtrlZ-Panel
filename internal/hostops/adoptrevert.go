package hostops

// The way back of `ctrlz adopt` (P7 panel conversion 10): from any point of a run that has no result back to the hand-made panel,
// and then the end of the run as reverted. Each step asks the disk what there is to do, so a try that failed or was cut anywhere is
// begun again from step 1, at once or after a boot. No step before step 6 needs room on the disk: a full disk is one of the reasons
// the way back runs, and step 6 is the one that frees it.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	chmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/clickhouse"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// The limits of the steps of 10. Step 1 is the kill of the job (AdoptBackStopLimit, the command line's), the wait for the host lock
// and the scratch; step 4 takes its time only when Docker is down or hangs. All of them together stay under TimeoutStartSec of the
// back unit (TestAdoptLimits), so that a try ends by itself and is repeated, and is never cut by systemd in the middle of a step
// that had time left.
const (
	// AdoptBackStopLimit is the time the kill of the job and its read back have.
	AdoptBackStopLimit  = 5 * time.Second
	adoptBackScratch    = 5 * time.Second
	adoptBackStep2Limit = time.Second       // the decision table reads two files
	adoptBackStep3Limit = 75 * time.Second  // the gate, the host files, the old firewall
	adoptBackStep4Limit = 180 * time.Second // Docker
	adoptBackStep5Limit = 60 * time.Second  // the new stack down
	adoptBackStep6Limit = 30 * time.Second  // the volumes
	adoptBackStep7Limit = 110 * time.Second // the old stack up
	adoptBackStep8Limit = 180 * time.Second // its health
	// Short, since the unit has little to spare. A finish that is cut here is the whole work of the next try, which gives it
	// adoptFinishLimit.
	adoptBackStep9Limit = 8 * time.Second // the result and the end

	// adoptBackDataLimit and adoptBackViewsLimit are within step 7: the stores alone, and then the look at the views of ClickHouse
	// with their repair.
	adoptBackDataLimit  = 60 * time.Second
	adoptBackViewsLimit = 20 * time.Second

	// adoptBackHealthWithin is how long the old stack has to answer in step 8, within the limit of the step.
	adoptBackHealthWithin = 150 * time.Second
	adoptBackProbeLimit   = 30 * time.Second
)

// adoptOldSSH is the rule of an old table that lets SSH in, as loose as the old loader's own check: a stricter one here could hold a
// loaded old firewall to be missing and repeat the way back for ever.
var adoptOldSSH = regexp.MustCompile(`tcp dport[^\n;]*[^0-9\n]22(?:[^0-9\n]|\n|$)`)

// The words of adopt.json that only the way back writes.
const (
	// adoptCodeOldUnhealthy is an old panel that was still red at the end: it is let in all the same, since the old code on the old
	// data is the best state there is, and a closed panel helps nobody.
	adoptCodeOldUnhealthy = "old_unhealthy"
	// adoptCodeInterrupted is a run that ended with no word of its own: a deadline, a boot, a kill or `adopt back`.
	adoptCodeInterrupted = "interrupted"
)

// adoptDockerHung is the mark, in the work directory, of a try in which a call of Docker ran into its limit: the next try restarts
// Docker before it asks it anything (10 step 4).
const adoptDockerHung = "docker.hung"

const (
	adoptDockerUnit = "docker.service"
	adoptChronyUnit = "chrony.service"
	adoptOldTable   = "ctrlz"
)

type adoptBack struct {
	env   AdoptWindowEnv
	guard AdoptGuard
	store AdoptStore
	// found is adopt.json as this try read it: damaged or gone only with the boot rule there.
	found AdoptFound
	// aside are the places whose original stands renamed, as step 5 asked.
	aside []string
	// unhealthy says the old stack was still red at the end of step 8.
	unhealthy bool
}

// adoptRevert is steps 2 to 9. The caller has done step 1 and holds the host lock.
func adoptRevert(ctx context.Context, env AdoptWindowEnv, v AdoptVerdict) error {
	b := &adoptBack{env: env, guard: env.guard(), store: env.store()}
	b.found = b.store.Load()
	if !v.OldUntouched {
		for _, s := range []struct {
			n     int
			limit time.Duration
			do    func(context.Context) error
		}{
			{3, adoptBackStep3Limit, b.restoreHost},
			{4, adoptBackStep4Limit, b.startDocker},
			{5, adoptBackStep5Limit, b.newDown},
			{6, adoptBackStep6Limit, b.volumesBack},
			{7, adoptBackStep7Limit, b.oldUp},
		} {
			env.say("adopt back: step %d", s.n)
			sctx, cancel := context.WithTimeout(ctx, s.limit)
			err := s.do(sctx)
			cancel()
			if err != nil {
				return fmt.Errorf("adopt back: step %d, which is tried again: %w", s.n, err)
			}
		}
		env.say("adopt back: step 8")
		hctx, cancel := context.WithTimeout(ctx, adoptBackStep8Limit)
		err := b.oldHealth(hctx)
		cancel()
		// A try that was stopped from outside says nothing about the panel: it must not end the run as unhealthy.
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			b.unhealthy = true
			env.say("adopt back: the old panel is not healthy (%v); it is let in all the same, look at it now", err)
		}
	}
	env.say("adopt back: step 9")
	ectx, cancel := context.WithTimeout(ctx, adoptBackStep9Limit)
	defer cancel()
	if err := b.writeReverted(ectx); err != nil {
		return fmt.Errorf("adopt back: writing the result: %w", err)
	}
	if err := adoptFinishReverted(ectx, env); err != nil {
		return fmt.Errorf("adopt back: the finish: %w", err)
	}
	env.say("adopt back: the old panel is back")
	return nil
}

// docker runs a verb of the script that asks Docker. A call that ran into its limit (the script's 124, or the whole verb's) marks
// Docker as hung.
func (b *adoptBack) docker(ctx context.Context, limit time.Duration, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	out, err := adoptVerb(cctx, b.env.Run, limit, nil, args...)
	if err != nil && (ExitCode(err) == 124 || cctx.Err() != nil) {
		// A mark that can not be written only loses a restart of Docker; the try fails as it would anyway.
		if werr := adoptMark(filepath.Join(b.env.Guard.Work, adoptDockerHung)); werr != nil {
			b.env.say("adopt back: the mark of a hung Docker was not written: %v", werr)
		}
	}
	return out, err
}

// adoptMark leaves an empty file whose being there is the whole message.
func adoptMark(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil // marked by an earlier try
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func (b *adoptBack) systemctl(ctx context.Context, args ...string) error {
	if _, err := b.env.Run.Run(ctx, "systemctl", args...); err != nil {
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// restoreHost is step 3: the gate anew, then the host files of before, and the old firewall loaded by the old loader. current and
// compose.env go in step 5, with the stack that reads them.
func (b *adoptBack) restoreHost(ctx context.Context) error {
	var gate GateInput
	if raw, err := readCapped(filepath.Join(b.env.Guard.Work, adoptGateInName), 1<<20); err != nil || json.Unmarshal(raw, &gate) != nil {
		// Without the input the gate is as closed to everybody; only the probes of the hub fail while it stands.
		b.env.say("adopt back: what the gate was made of does not read; the gate is closed without its probes")
		gate = GateInput{}
	}
	if err := b.guard.ReloadGate(ctx, gate); err != nil {
		return fmt.Errorf("the gate: %w", err)
	}
	m, err := readAdoptManifest(b.env.Guard.Work)
	if err != nil {
		return err
	}
	if m == nil {
		b.env.say("adopt back: there is no copy of the host files, so none of them was changed")
		return nil
	}
	if err := b.removeNewUnits(ctx, m); err != nil {
		return err
	}
	if err := b.putFilesBack(ctx, m); err != nil {
		return err
	}
	if err := b.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := b.oldUnitStates(ctx, m); err != nil {
		return err
	}
	if err := b.oldFirewall(ctx, m); err != nil {
		return err
	}
	// The mark says that chrony started on the leaf of the release's hub, which the restart below ends. `current` still names that
	// release here.
	if err := os.Remove(ntsMark(filepath.Join(b.env.Paths.Opt, "current"))); err != nil && !errors.Is(err, fs.ErrNotExist) {
		b.env.say("adopt back: the mark of chrony's start was not removed: %v", err)
	}
	// chrony reads files the takeover wrote; whether they differ now does not say whether chrony read the other ones.
	if err := b.systemctl(ctx, "restart", adoptChronyUnit); err != nil {
		// Time to the nodes waits for a person; the panel does not.
		b.env.say("adopt back: chrony was not restarted: %v", err)
	}
	return nil
}

// removeNewUnits stops what of the release's host layer may be at work and takes away the unit files that were not there before:
// the path unit and the timers first, so that none starts the service again. The units of adopt stay: they are the way back.
func (b *adoptBack) removeNewUnits(ctx context.Context, m *adoptManifest) error {
	dir := b.env.Host.HostTool.SystemdDir
	now, err := adoptUnitFiles(dir)
	if err != nil {
		return err
	}
	old := map[string]bool{}
	for _, n := range m.UnitFiles {
		old[n] = true
	}
	var added []string
	for _, n := range now {
		if !old[n] && !strings.HasPrefix(filepath.Base(n), "ctrlz-adopt") {
			added = append(added, n)
		}
	}
	stop := []string{adoptFirewallPath, adoptFirewallTimer, adoptFirewallService}
	for _, n := range added {
		if adoptIsUnit(n) {
			stop = append(stop, n)
		}
	}
	rank := func(u string) int {
		switch filepath.Ext(u) {
		case ".path":
			return 0
		case ".timer":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(stop, func(a, c string) int { return rank(a) - rank(c) })
	for _, u := range slices.Compact(stop) {
		if err := b.guard.stopUnit(ctx, u); err != nil {
			return err
		}
	}
	for _, n := range added {
		if adoptIsUnit(n) {
			// Before the file goes: `disable` takes the links by what the file says, and a failed unit whose file is gone stays listed.
			if err := b.systemctl(ctx, "disable", n); err != nil {
				return err
			}
			if err := b.guard.clearFailed(ctx, n); err != nil {
				return err
			}
		}
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(n))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("removing the unit %s: %w", n, err)
		}
	}
	return nil
}

// adoptIsUnit says a name of adoptUnitFiles is a unit of its own. A drop-in and a file that is none are only removed: systemd refuses
// to stop what is no unit name, which would repeat the way back for ever.
func adoptIsUnit(name string) bool {
	return !strings.Contains(name, "/") &&
		slices.Contains([]string{".service", ".timer", ".path", ".socket"}, filepath.Ext(name))
}

// putFilesBack makes each place of 4.1 as the copy holds it, except the three that wait until step 5 has removed the new containers:
// current and compose.env, which they are started from, and the node file, whose directory the worker of the release owns. That worker
// writes the file again as soon as it misses it, so taken away here it would stay. A file that is there as it was is not written, and one that differs is replaced by a second name of its copy, so no byte is written.
func (b *adoptBack) putFilesBack(ctx context.Context, m *adoptManifest) error {
	later := map[string]bool{
		filepath.Join(b.env.Paths.Opt, "current"):    true,
		filepath.Join(b.env.Host.Etc, "compose.env"): true,
		adoptNodeFile(b.env.Host):                    true,
	}
	known := map[string]bool{}
	for _, e := range m.Entries {
		known[e.Path] = true
	}
	for _, e := range m.Entries {
		if later[e.Path] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := b.putBack(e); err != nil {
			return fmt.Errorf("putting back %s: %w", e.Path, err)
		}
	}
	// What the takeover or the release's firewall run added in the kept directories and under the kept names goes.
	var extra []string
	for _, e := range m.Entries {
		if e.Kind != "dir" {
			continue
		}
		children, err := os.ReadDir(e.Path)
		if err != nil {
			return err
		}
		for _, c := range children {
			extra = append(extra, filepath.Join(e.Path, c.Name()))
		}
	}
	_, globs := adoptKeptPaths(b.env.Host, b.env.Paths)
	for _, g := range globs {
		found, err := filepath.Glob(g)
		if err != nil {
			return err
		}
		extra = append(extra, found...)
	}
	for _, p := range extra {
		if known[p] {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return fmt.Errorf("removing %s: %w", p, err)
		}
	}
	return nil
}

// putBack makes one place as the manifest says it was.
func (b *adoptBack) putBack(e adoptFileEntry) error {
	switch e.Kind {
	case "absent":
		return os.RemoveAll(e.Path)
	case "dir":
		fi, err := os.Lstat(e.Path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && !fi.IsDir() {
			if err := os.Remove(e.Path); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(e.Path, 0o755); err != nil {
			return err
		}
		return b.setOwnerMode(e.Path, e)
	case "link":
		if t, err := os.Readlink(e.Path); err == nil && t == e.Target {
			return nil
		}
		if fi, err := os.Lstat(e.Path); err == nil && fi.IsDir() {
			if err := os.RemoveAll(e.Path); err != nil {
				return err
			}
		}
		return setLink(e.Path, e.Target)
	case "file":
		return b.putFileBack(e)
	}
	return fmt.Errorf("the copy holds an entry of an unknown kind %q", e.Kind)
}

func (b *adoptBack) putFileBack(e adoptFileEntry) error {
	if e.Copy == "" || strings.Trim(e.Copy, "0123456789") != "" {
		return errors.New("the copy names no file of its own")
	}
	saved := filepath.Join(b.env.Guard.Work, adoptFilesDir, e.Copy)
	want, err := readCapped(saved, adoptCapOf(b.env.Host.HostTool.Tool, e.Path))
	if err != nil {
		return fmt.Errorf("reading the copy: %w", err)
	}
	if holds(e.Path, want) {
		return b.setOwnerMode(e.Path, e)
	}
	if fi, err := os.Lstat(e.Path); err == nil && fi.IsDir() {
		if err := os.RemoveAll(e.Path); err != nil {
			return err
		}
	}
	dir := filepath.Dir(e.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := b.setOwnerMode(saved, e); err != nil {
		return err
	}
	// A second name beside the target and a rename over it: one step, no block of the disk, and the copy stays under its own name for
	// a later try.
	// A name that starts with a dot is no unit and matches no `ctrlz-*` pattern, should a cut leave it.
	tmp := filepath.Join(dir, "."+filepath.Base(e.Path)+".ctrlz-adopt-new")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Link(saved, tmp); err != nil {
		// The target is on another file system than the copy: the bytes are written, which needs room.
		if err := WriteAtomic(dir, filepath.Base(e.Path), want, entryMode(e), nil); err != nil {
			return err
		}
		return b.setOwnerMode(e.Path, e)
	}
	if err := os.Rename(tmp, e.Path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return flushDir(dir)
}

func entryMode(e adoptFileEntry) os.FileMode {
	mode := os.FileMode(e.Mode & 0o777)
	if e.Mode&0o2000 != 0 {
		mode |= os.ModeSetgid
	}
	return mode
}

// setOwnerMode gives path the owner and mode of the entry, and leaves one that has them alone.
func (b *adoptBack) setOwnerMode(path string, e adoptFileEntry) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if uid, gid, ok := ownerOf(fi); !ok || uid != e.UID || gid != e.GID {
		if err := b.env.chown(path, e.UID, e.GID); err != nil {
			return err
		}
	}
	// After the owner: a change of the owner can clear the setgid bit. Neither change follows a link: the node file lies in a directory
	// a container writes, and a link swapped in after the look above would have root change a file of that container's choice.
	if want := entryMode(e); fi.Mode()&(os.ModePerm|os.ModeSetgid) != want {
		return setMode(path, want)
	}
	return nil
}

// oldUnitStates gives the units of before the enabled state they had: `reenable` also takes away the links that the release's file
// of the same name made.
func (b *adoptBack) oldUnitStates(ctx context.Context, m *adoptManifest) error {
	for _, u := range m.Units {
		var steps [][]string
		switch {
		case u.Name == "nftables.service":
			// The takeover masks it. Nothing starts it here: it would load a table of its own.
			if u.Enabled != "masked" && u.Enabled != "not-found" {
				steps = append(steps, []string{"unmask", u.Name})
				if u.Enabled == "enabled" {
					steps = append(steps, []string{"enable", u.Name})
				}
			}
		case !strings.HasPrefix(u.Name, "ctrlz-firewall"):
		case u.Enabled == "enabled":
			steps = append(steps, []string{"reenable", u.Name})
		case u.Enabled == "disabled":
			steps = append(steps, []string{"disable", u.Name})
		}
		for _, s := range steps {
			if err := b.systemctl(ctx, s...); err != nil {
				return err
			}
		}
	}
	return nil
}

// oldFirewall loads the old firewall with the old loader, which the restart of the old service runs, and reads back that the tables
// stand and let SSH in. Then the old timer of its check goes on, if it did before.
func (b *adoptBack) oldFirewall(ctx context.Context, m *adoptManifest) error {
	if !slices.Contains(m.UnitFiles, adoptFirewallService) {
		return fmt.Errorf("the copy holds no %s, so there is no old firewall to load", adoptFirewallService)
	}
	if err := b.guard.clearFailed(ctx, adoptFirewallService); err != nil {
		return err
	}
	if err := b.systemctl(ctx, "restart", adoptFirewallService); err != nil {
		return err
	}
	out, err := b.env.Run.Run(ctx, "nft", "list", "tables")
	if err != nil {
		return fmt.Errorf("the tables can not be listed: %w", err)
	}
	if !slices.ContainsFunc(strings.Split(string(out), "\n"), func(l string) bool { return strings.TrimSpace(l) == "table inet "+adoptOldTable }) {
		return errors.New("the old firewall is not loaded")
	}
	for _, table := range []string{adoptOldTable, Table} {
		out, err := b.env.Run.Run(ctx, "nft", "list", "chain", "inet", table, "input")
		if err != nil {
			return fmt.Errorf("the input chain of inet %s can not be listed: %w", table, err)
		}
		if text := string(out); !strings.Contains(text, "policy drop;") || !adoptOldSSH.MatchString(text) {
			return fmt.Errorf("the input chain of inet %s is not at policy drop with SSH let in", table)
		}
	}
	for _, u := range m.Units {
		if u.Name == adoptFirewallTimer && u.Active == "active" {
			return b.systemctl(ctx, "start", adoptFirewallTimer)
		}
	}
	return nil
}

// readAdoptManifest is manifest.json of the copy of the host files, or nil when no copy was made. The copy is renamed into place
// whole, so a directory without a manifest is damage and not "no copy".
func readAdoptManifest(work string) (*adoptManifest, error) {
	dir := filepath.Join(work, adoptFilesDir)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	raw, err := readCapped(filepath.Join(dir, adoptManifestName), 1<<20)
	if err != nil {
		return nil, fmt.Errorf("the list of the copied host files does not read: %w", err)
	}
	m := &adoptManifest{}
	if err := json.Unmarshal(raw, m); err != nil || len(m.Entries) == 0 {
		return nil, errors.New("the list of the copied host files is damaged")
	}
	for _, e := range m.Entries {
		if !filepath.IsAbs(e.Path) {
			return nil, errors.New("the list of the copied host files names a path that is not whole")
		}
	}
	return m, nil
}

// startDocker is step 4. A Docker that hung in the last try is restarted, one that is not running is started. Both come after step 3:
// a half replaced drop-in or firewall file keeps Docker down.
func (b *adoptBack) startDocker(ctx context.Context) error {
	mark := filepath.Join(b.env.Guard.Work, adoptDockerHung)
	hung, err := present(mark)
	if err != nil {
		return err
	}
	verb := "start"
	if hung {
		verb = "restart"
	} else if state, err := b.guard.activeState(ctx, adoptDockerUnit); err == nil && state == "active" {
		return nil
	}
	// A unit that failed too often is not started until its count is cleared.
	if err := b.systemctl(ctx, "reset-failed", adoptDockerUnit); err != nil {
		b.env.say("adopt back: %v", err)
	}
	if err := b.systemctl(ctx, verb, adoptDockerUnit); err != nil {
		return err
	}
	if hung {
		return os.Remove(mark)
	}
	return nil
}

// newDown is step 5. It does something only when a volume was set aside: no name with .pre-adopt is there before the old stack is
// fully down, so then every container of the project is a new one.
func (b *adoptBack) newDown(ctx context.Context) error {
	out, err := b.docker(ctx, 30*time.Second, "pre-list", "whole")
	if err != nil {
		return err
	}
	b.aside = strings.Fields(out)
	// Nothing set aside says the panel was not taken over: no container of the release was made, and no current or compose.env.
	taken := len(b.aside) > 0
	if taken {
		if _, err := b.docker(ctx, adoptBackStep5Limit, "new-down"); err != nil {
			return err
		}
	}
	m, err := readAdoptManifest(b.env.Guard.Work)
	if err != nil {
		return err
	}
	// The places step 3 left for now: each goes to how it was, which is absent on the panel as it stands today.
	put := func(p string, otherwise *adoptFileEntry) error {
		e := otherwise
		if m != nil {
			if i := slices.IndexFunc(m.Entries, func(x adoptFileEntry) bool { return x.Path == p }); i >= 0 {
				e = &m.Entries[i]
			}
		}
		if e == nil {
			return nil
		}
		if err := b.putBack(*e); err != nil {
			return fmt.Errorf("putting back %s: %w", p, err)
		}
		return nil
	}
	// The node file goes by the copy alone: with no entry of it there is nothing known to put there, and nothing to take away.
	if err := put(adoptNodeFile(b.env.Host), nil); err != nil {
		return err
	}
	if !taken {
		return nil
	}
	for _, p := range []string{filepath.Join(b.env.Paths.Opt, "current"), filepath.Join(b.env.Host.Etc, "compose.env")} {
		if err := put(p, &adoptFileEntry{Path: p, Kind: "absent"}); err != nil {
			return err
		}
	}
	// The copied secrets. The old secrets were never touched.
	if err := os.RemoveAll(b.env.Paths.Secrets); err != nil {
		return fmt.Errorf("removing the copied secrets: %w", err)
	}
	return nil
}

// volumesBack is step 6. It asks the disk again at the end: an original that the list of step 5 did not have would leave the old panel
// to start on the copy, which the release may have changed, under a result that says all is back and is never looked at again.
func (b *adoptBack) volumesBack(ctx context.Context) error {
	for _, name := range b.aside {
		if _, err := b.docker(ctx, adoptBackStep6Limit, "put-back", name); err != nil {
			return err
		}
	}
	out, err := b.docker(ctx, adoptBackStep6Limit, "pre-list", "whole")
	if err != nil {
		return err
	}
	if left := strings.Fields(out); len(left) > 0 {
		return fmt.Errorf("still set aside after the volumes were put back: %s", strings.Join(left, ", "))
	}
	return nil
}

// oldUp is step 7. The stores start alone first, so that the views of ClickHouse are whole before any app writes. A start that is
// slow is no hung Docker, so its limit leaves no mark.
func (b *adoptBack) oldUp(ctx context.Context) error {
	dir := filepath.Join(b.env.Paths.Opt, "deploy", "compose")
	// Not fatal: a store that does not come up fails the start of the whole stack below, which is what decides.
	if _, err := adoptVerb(ctx, b.env.Run, adoptBackDataLimit, nil, "old-data", dir); err != nil {
		b.env.say("adopt back: the stores of the old panel were not waited for: %v", err)
	}
	b.oldViews(ctx)
	_, err := adoptVerb(ctx, b.env.Run, adoptBackStep7Limit, nil, "old-up", dir)
	return err
}

// oldViews makes a view that a run cut inside the window's migrate-analytics left dropped. The old release does not know how: its
// own migrate-analytics finds its versions recorded and does nothing, and what the old hub inserts would never reach that rollup.
// Best effort, with a limit of its own: statistics matter less than a panel that is back.
func (b *adoptBack) oldViews(ctx context.Context) {
	up, err := adoptViewsSQL()
	if err == nil {
		var out string
		out, err = adoptVerb(ctx, b.env.Run, adoptBackViewsLimit, strings.NewReader(up), "old-views")
		if err == nil && strings.TrimSpace(out) == "made" {
			b.env.say("adopt back: a view of ClickHouse that the run left missing was made again")
		}
	}
	if err != nil {
		b.env.say("adopt back: statistics views of ClickHouse may be missing, and what is recorded until they are made is left out of "+
			"those statistics: %v", err)
	}
}

// adoptViewsSQL is the Up section of the migrations of adoptCHExpand, from the copy the tool carries. Each of them only drops views
// and makes them again, so it may run over data that has them already.
func adoptViewsSQL() (string, error) {
	var out strings.Builder
	for _, v := range adoptCHExpand() {
		names, err := fs.Glob(chmigrations.Migrations, fmt.Sprintf("%04d_*.sql", v))
		if err != nil || len(names) != 1 {
			return "", fmt.Errorf("the tool does not carry ClickHouse migration %d", v)
		}
		b, err := fs.ReadFile(chmigrations.Migrations, names[0])
		if err != nil {
			return "", fmt.Errorf("reading %s: %w", names[0], err)
		}
		_, up, hasUp := strings.Cut(string(b), "-- +goose Up")
		up, _, hasDown := strings.Cut(up, "-- +goose Down")
		if !hasUp || !hasDown {
			return "", fmt.Errorf("%s has no Up and Down", names[0])
		}
		out.WriteString(up)
	}
	return out.String(), nil
}

// adoptOldCompose answers CheckServices for the old stack, which has no release's script: every service of 09ed8b57 is asked for by
// name, so that one with no container at all is not read as fine.
type adoptOldCompose struct{ b *adoptBack }

func (c adoptOldCompose) Do(ctx context.Context, verb string, _ ...string) ([]byte, error) {
	if verb != "health" {
		return nil, fmt.Errorf("the old panel has no verb %q", verb)
	}
	out, err := c.b.docker(ctx, adoptBackProbeLimit, "old-health")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			seen[f[0]] = true
		}
	}
	for _, s := range adoptServices() {
		if !seen[s] {
			out += s + " missing\n"
		}
	}
	return []byte(out), nil
}

// oldHealth is step 8: the end test of `upgrade` asked of the old stack.
func (b *adoptBack) oldHealth(ctx context.Context) error {
	env := b.env
	return CheckServices(ctx, HealthEnv{
		Compose: adoptOldCompose{b},
		Ready: func(ctx context.Context) error {
			// No mark of a hung Docker: an application that answers slowly is the usual reason this one runs out of time.
			_, err := adoptVerb(ctx, env.Run, adoptBackProbeLimit, nil, "old-ready")
			return err
		},
		Hosts: func() (string, string, error) {
			raw, err := readCapped(filepath.Join(env.Paths.Opt, "deploy", "compose", ".env"), 1<<20)
			if err != nil {
				return "", "", errors.New("the .env of the old panel is not readable")
			}
			return adoptEnvValue(string(raw), "CTRLZ_PANEL_HOST"), adoptEnvValue(string(raw), "CTRLZ_ADMIN_HOST"), nil
		},
		GET: env.GET,
		LeaseLive: func(ctx context.Context) (bool, error) {
			out, err := b.docker(ctx, adoptBackProbeLimit, "db-lease")
			return strings.TrimSpace(out) == "1", err
		},
		HubPin: func(ctx context.Context) ([]byte, error) {
			out, err := b.docker(ctx, adoptBackProbeLimit, "hub-pin")
			if err != nil {
				return nil, err
			}
			pin, err := adoptPinHex(out)
			if err != nil {
				return nil, err
			}
			if was := b.found.State.HubPin; was != "" && was != pin {
				return nil, errors.New("the hub's pin is not the one of before the run")
			}
			return hex.DecodeString(pin)
		},
		HubSPKI: env.HubSPKI, Now: env.Now,
		Sleep:        func(d time.Duration) { _ = env.sleep(ctx, d) },
		ProbeTimeout: adoptBackProbeLimit,
		Within:       adoptBackHealthWithin,
		Every:        adoptPoll,
	})
}

// writeReverted is the write that ends the run, first of step 9: everything after it is a finish that closes nothing again. A file
// that is damaged or gone is written anew beside the boot rule (Salvage).
func (b *adoptBack) writeReverted(ctx context.Context) error {
	code := func(had string) string {
		switch {
		case b.unhealthy:
			return adoptCodeOldUnhealthy
		case had != "":
			return had
		}
		return adoptCodeInterrupted
	}
	f := b.store.Load()
	if f.Exists && f.Problem == nil {
		_, err := b.store.Update(ctx, func(st *AdoptState) { st.Result, st.Code = hostlock.AdoptReverted, code(st.Code) })
		return err
	}
	rule, err := b.guard.BootRule()
	if err != nil {
		return err
	}
	now := b.env.Now().UTC().Format(time.RFC3339)
	// The old stack may have been stopped: what a lost file knew is not known, and the finish takes away what a run leaves.
	st := AdoptState{Run: newRunID(), OldCommit: adoptOldCommit, StartedAt: now, StoppedAt: now, Result: hostlock.AdoptReverted, Code: code("")}
	if m, err := readAdoptManifest(b.env.Guard.Work); err == nil && m != nil && m.Run != "" {
		st.Run = m.Run
	}
	if p, err := ReadAdoptPrepared(b.env.Guard.Work, b.env.Now()); err == nil {
		st.Release, st.ArchiveSHA256 = p.Release, p.ArchiveSHA256
	}
	err = b.store.Salvage(ctx, st, rule)
	if errors.Is(err, ErrAdoptCopyLost) {
		b.env.say("adopt back: %v", err)
		return nil
	}
	return err
}

// adoptFinishReverted is the rest of step 9, once the result is written: it opens the panel, starts the certificate timer again and
// takes away what only this run could use. It can be run again from its start and never closes the panel.
func adoptFinishReverted(ctx context.Context, env AdoptWindowEnv) error {
	store, guard := env.store(), env.guard()
	f := store.Load()
	if f.Finished {
		return guard.StandDown(ctx)
	}
	if !f.Exists || f.Problem != nil || f.State.Result != hostlock.AdoptReverted {
		return errors.New("hostops: there is no reverted run to finish")
	}
	if err := guard.OpenGate(ctx); err != nil {
		return fmt.Errorf("opening the gate: %w", err)
	}
	if err := adoptStartRenewTimer(ctx, env); err != nil {
		return err
	}
	// A later run must never find an old copy of the host files, and after a run that stopped the old panel a new rehearsal.
	gone := []string{adoptFilesDir, adoptFilesDir + ".tmp", adoptDockerHung}
	if f.State.StoppedAt != "" {
		gone = append(gone, adoptPreparedFile)
	}
	for _, name := range gone {
		if err := os.RemoveAll(filepath.Join(env.Guard.Work, name)); err != nil {
			return fmt.Errorf("removing %s: %w", name, err)
		}
	}
	if _, err := store.Update(ctx, func(s *AdoptState) { s.FinishedAt = env.Now().UTC().Format(time.RFC3339) }); err != nil {
		return fmt.Errorf("writing finished_at: %w", err)
	}
	return guard.StandDown(ctx)
}
