package hostops

// Step 6 of the window, the host takeover (P7 panel conversion 6.3): the hand-made host layer gives way to the release's. The one
// trap is that the live ctrlz-firewall.service is RemainAfterExit and therefore active for ever: had its file only been replaced,
// every later start by the path unit, the timer or Docker would do nothing. So the old units are stopped first, and the new service
// is read back as having really run.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

const (
	adoptFirewallService = "ctrlz-firewall.service"
	adoptFirewallPath    = "ctrlz-firewall.path"
	adoptFirewallTimer   = "ctrlz-firewall.timer"
)

// adoptOldUnits are the units of the hand-made firewall that may be running. None has an ExecStop, so the tables stay.
func adoptOldUnits() []string {
	return []string{adoptFirewallTimer, "ctrlz-firewall-check.service", adoptFirewallService}
}

func (j *adoptJob) takeOver(ctx context.Context) error {
	env, h := j.env, j.env.Host
	for _, u := range adoptOldUnits() {
		if err := j.stopOldUnit(ctx, u); err != nil {
			return err
		}
	}
	tree, err := adoptTree(env)
	if err != nil {
		return err
	}
	if err := tree.Switch(j.k.Name); err != nil {
		return fmt.Errorf("linking current: %w", err)
	}
	if err := trust.UpdateVersions(h.Trust, func(v *trust.Versions) { raiseVersions(v, j.k) }); err != nil {
		return fmt.Errorf("writing versions.json: %w", err)
	}
	if err := setLink(h.RootSymlnk, filepath.Join(h.Trust, trust.RootFile)); err != nil {
		return fmt.Errorf("linking root.json: %w", err)
	}
	if err := j.missingDirs(); err != nil {
		return err
	}
	if err := j.placeConfigs(); err != nil {
		return err
	}
	// The hand-made masks it already. The firewall run fails on a host where it is not masked.
	if _, err := env.Run.Run(ctx, "systemctl", "mask", "nftables.service"); err != nil {
		return errors.New("nftables.service was not masked")
	}
	if err := ApplyHost(ctx, ApplyHostInput{HostDir: filepath.Join(j.k.Dir, "host"), Paths: h.HostTool, Run: env.Run, Panel: true, HoldTimers: true}); err != nil {
		return err
	}
	if err := j.startFirewall(ctx); err != nil {
		return err
	}
	return adoptFirewallStands(ctx, env.Run)
}

// stopOldUnit stops one hand-made unit and reads that it runs nothing: a unit that is not there has nothing to stop.
func (j *adoptJob) stopOldUnit(ctx context.Context, unit string) error {
	_, stopErr := j.env.Run.Run(ctx, "systemctl", "stop", unit)
	state, err := j.env.guard().activeState(ctx, unit)
	if err != nil {
		return err
	}
	if !stopped(state) {
		return errors.Join(fmt.Errorf("%s still runs", unit), stopErr)
	}
	return nil
}

// missingDirs makes the directories of the release layout that are not there, with their owners. One that is there is left as the
// old panel had it, the inbox of the update hold among them (D109).
func (j *adoptJob) missingDirs() error {
	h := j.env.Host
	for _, d := range dirSpecs(h) {
		if err := j.makeDirWhole(d.path, d.mode, d.uid, d.uid); err != nil {
			return err
		}
	}
	// The NTS directory of chrony, as `install` makes it: written by the hub, read by chrony through its group.
	nts := filepath.Join(h.Chrony, "ctrlz-nts")
	if there, err := present(nts); err != nil || there {
		return err
	}
	gid, err := groupID(h.EtcGroup, "_chrony")
	if err != nil {
		return err
	}
	return j.makeDirWhole(nts, os.ModeSetgid|0o750, serviceUID, gid)
}

// makeDirWhole makes a directory that is not there so that it appears with its mode and owner in one step: under a name beside its
// place, then renamed. One that is there is left alone, which is why a half made one must never have the name: a run cut between
// mkdir and chown would leave it root's for every later run, and the way back does not remove it.
func (j *adoptJob) makeDirWhole(path string, mode os.FileMode, uid, gid int) error {
	if there, err := present(path); err != nil || there {
		return err
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(parent, "."+filepath.Base(path)+".ctrlz-adopt-new")
	// Only a cut run leaves one, and nothing was put in it.
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Mkdir(tmp, mode.Perm()); err != nil {
		return err
	}
	if err := j.env.chown(tmp, uid, gid); err != nil {
		return fmt.Errorf("owner of %s: %w", path, err)
	}
	// After the owner, since a change of the owner can clear the setgid bit; and past the umask of the mkdir.
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return flushDir(parent)
}

// placeConfigs puts firewall.conf, chrony.conf, the first node file and daemon.json in place, and takes away what of the old layout
// would go on acting beside them.
func (j *adoptJob) placeConfigs() error {
	env, h := j.env, j.env.Host
	if err := mkdirWrite(filepath.Join(h.Etc, "firewall.conf"), []byte(j.report.HostFile), 0o644); err != nil {
		return fmt.Errorf("writing firewall.conf: %w", err)
	}
	panelConf, err := readCapped(filepath.Join(j.k.Dir, "deploy", "chrony", "panel.conf"), 1<<20)
	if err != nil {
		return errors.New("the release has no deploy/chrony/panel.conf")
	}
	// No --ntp source: the live file has the directives of panel.conf and no other (check chrony_differs), sources among them.
	if err := mkdirWrite(env.Paths.ChronyConf, []byte(ChronyConf(string(panelConf), nil)), 0o644); err != nil {
		return fmt.Errorf("writing chrony.conf: %w", err)
	}
	// The hand-made allow files go: a revoked node would keep its allow line. The firewall run writes its own one.
	olds, err := filepath.Glob(filepath.Join(env.Paths.ChronyDir, "*.conf"))
	if err != nil {
		return err
	}
	for _, f := range olds {
		if filepath.Base(f) == "ctrlz.conf" {
			continue
		}
		if err := os.Remove(f); err != nil {
			return fmt.Errorf("removing the allow file %s: %w", filepath.Base(f), err)
		}
	}
	if err := j.dropOldChronyDropIns(); err != nil {
		return err
	}
	if err := j.writeFirstNodes(); err != nil {
		return fmt.Errorf("writing the first node file: %w", err)
	}
	// Docker is not restarted: the old stack is down and the new one starts over the running daemon.
	if err := mkdirWrite(env.Paths.DaemonJSON, DaemonJSON(), 0o644); err != nil {
		return fmt.Errorf("writing daemon.json: %w", err)
	}
	return nil
}

// dropOldChronyDropIns removes a drop-in of chrony.service that runs something out of the old tree (deploy/chrony/
// ctrlz-nts-started.conf): after the conversion that path is gone. Without it the hub's "restart chrony" alert is closed by hand.
func (j *adoptJob) dropOldChronyDropIns() error {
	files, err := filepath.Glob(filepath.Join(j.env.Host.HostTool.SystemdDir, "chrony.service.d", "*.conf"))
	if err != nil {
		return err
	}
	old := filepath.ToSlash(filepath.Join(j.env.Paths.Opt, "deploy")) + "/"
	for _, f := range files {
		// The limit of the copy of the host files: a drop-in that `check` took must not stop the takeover.
		b, err := readCapped(f, adoptFileCap)
		if err != nil {
			return fmt.Errorf("reading %s: %w", filepath.Base(f), err)
		}
		if strings.Contains(string(b), old) {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	return nil
}

// adoptLeafWait is shorter than the install's: the panel is closed meanwhile, and the hub has passed its checks, so its first pass
// is over.
const adoptLeafWait = 20 * time.Second

// checkStackAndTime is step 10: the checks, and then chrony on the leaf of the new hub, as `install` does it. chrony's last start was
// the firewall run's of the takeover, before that hub ran. It stands before the commit, so that the way back, which restarts chrony on
// the old files, undoes it; what it could not do is a warning and ends no run (LAB8B-5).
func (j *adoptJob) checkStackAndTime(ctx context.Context) error {
	if err := j.checkStack(ctx); err != nil {
		return err
	}
	env := j.env
	nts := ntsStart{Run: env.Run, Chrony: env.Host.Chrony, Release: j.k.Dir, Now: env.Now, Every: 2 * time.Second, Wait: adoptLeafWait,
		Sleep: env.sleep}
	if left := nts.restart(ctx); left != "" {
		env.say("adopt: warning: %s", left)
	}
	return nil
}

// writeFirstNodes writes the node file of the check with the time of now, by the writer the worker uses, so that the first firewall
// run does not close 9443 and time to the nodes.
func (j *adoptJob) writeFirstNodes() error {
	if j.report.NodeFile == nil {
		return errors.New("the check built no node file")
	}
	file := *j.report.NodeFile
	file.WrittenAt = j.env.Now().UTC()
	b, err := hostfw.Marshal(file)
	if err != nil {
		return err
	}
	return hostfw.WriteFile(filepath.Join(j.env.Host.Srv, "hostfw"), b)
}

// startFirewall is item 4 of the takeover: the new service runs now, not merely is "active" from before, and then the path unit and
// the timer start. They are not held: the run starts them anyway and the commit needs them.
func (j *adoptJob) startFirewall(ctx context.Context) error {
	env := j.env
	before, err := env.sinceBoot()
	if err != nil {
		return err
	}
	if _, err := env.Run.Run(ctx, "systemctl", "start", adoptFirewallService); err != nil {
		return adoptCode("firewall_not_ran", fmt.Errorf("%s did not start", adoptFirewallService))
	}
	out, err := env.Run.Run(ctx, "systemctl", "show", adoptFirewallService, "--property=Result", "--property=ActiveState",
		"--property=SubState", "--property=ExecMainStartTimestampMonotonic")
	if err != nil {
		return adoptCode("firewall_not_ran", err)
	}
	p := unitProperties(out)
	us, err := strconv.ParseInt(p["ExecMainStartTimestampMonotonic"], 10, 64)
	switch {
	case p["Result"] != "success":
		return adoptCode("firewall_not_ran", fmt.Errorf("%s ended with %s", adoptFirewallService, p["Result"]))
	case p["ActiveState"] == "active" && p["SubState"] == "exited":
		return adoptCode("firewall_not_ran", fmt.Errorf("%s still stands as the old unit that never runs again", adoptFirewallService))
	case err != nil || time.Duration(us)*time.Microsecond < before-2*time.Second:
		return adoptCode("firewall_not_ran", fmt.Errorf("%s did not run at this start", adoptFirewallService))
	}
	if _, err := env.Run.Run(ctx, "systemctl", "start", adoptFirewallPath, adoptFirewallTimer); err != nil {
		return adoptCode("firewall_not_ran", errors.New("the path unit and the timer of the firewall did not start"))
	}
	return nil
}

// adoptSSHAccept is the rule of the loaded table that lets SSH in.
var adoptSSHAccept = regexp.MustCompile(`(?m)tcp dport (?:22|\{(?:[^}]*[ ,])?22(?:[ ,][^}]*)?\}) (?:.* )?accept`)

// adoptFirewallStands is item 5 and check 9: the release's table is loaded with policy drop, port 22 is let in, the 9443 set is
// there and the hand-made table `inet ctrlz` is gone.
func adoptFirewallStands(ctx context.Context, run Runner) error {
	bad := func(why string) error { return adoptCode("firewall_bad", errors.New(why)) }
	out, err := run.Run(ctx, "nft", "list", "chain", "inet", Table, "input")
	if err != nil {
		return bad("the input chain of the new table can not be listed")
	}
	if text := string(out); !strings.Contains(text, "policy drop;") || !adoptSSHAccept.MatchString(text) {
		return bad("the input chain is not at policy drop with SSH let in")
	}
	if _, err := run.Run(ctx, "nft", "list", "set", "inet", Table, "src9443_4"); err != nil {
		return bad("the set of the node port is not there")
	}
	out, err = run.Run(ctx, "nft", "list", "tables")
	if err != nil {
		return bad("the tables can not be listed")
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == "table inet ctrlz" {
			return bad("the hand-made table inet ctrlz is still loaded")
		}
	}
	return nil
}
