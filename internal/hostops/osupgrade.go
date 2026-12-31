package hostops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// `ctrlz os upgrade FILE [--repair]` (p7-admin-ops 10.9 item 10, p6-ops 9.7 and the os part of 7.3): the panel host takes the same signed
// os_debs set the nodes take, through the same script and with the same safety. The set is checked by ReadArchive against the installed
// root, staged under a directory of root's, and installed by `apply-debs.sh os --stage DIR` of the signed set. The release tree has no
// part in it: an os set has no rollback, and the script's own dry run that may remove nothing is the guard.
//
// What a run leaves behind is made for the run after it. The copy of a set that did not install stays, since the commands the script
// prints name its files, until a later set verifies or the same one installs. The script runs on a context that the end of the command
// does not cancel, so a dropped SSH session does not stop apt half way. A Docker update restarts the daemon, which takes the panel's
// unit with it (osupgrade_stack.go): the operator is asked first, and the stack is started again whatever the script said.

// OSUpgradeConfig is what the command reads and runs.
type OSUpgradeConfig struct {
	Archive  string
	TrustDir string // /etc/ctrlz/trust
	StateDir string // /var/lib/ctrlz-host
	Now      func() time.Time
	// Run starts the script and host-compose.sh (`sh`), `dpkg-query` and `systemctl`, which hostexec lists.
	Run Runner
	Out io.Writer
	// Rec takes the run row and the audit note (10.9 items 7 and 9); nil records nothing, which only a test does.
	Rec UpgradeRecorder
	// Repair is `--repair`, passed to the script: dpkg first finishes what a cut run left.
	Repair bool
	// Approve is asked before anything on the host changes, with what the set would do to Docker. Its error ends the run with nothing
	// changed. Nil refuses a set that would move Docker, so no caller takes the panel down without having asked.
	Approve func(OSPlan) error
	// DpkgBusy says whether another apt or dpkg holds the package lock; nil is never. DpkgWait is how long such a run is waited for, 0
	// the default, and Sleep waits between two looks (nil is time.Sleep).
	DpkgBusy func() (bool, error)
	DpkgWait time.Duration
	Sleep    func(time.Duration)
	// ComposeScript is scripts/host-compose.sh of the release in use, asked whether the stack runs; empty is that release's own.
	ComposeScript string
	// UpgradeOpen refuses while an upgrade of the panel is open: the panel is then not started for an earlier run. Nil is never open.
	UpgradeOpen func() error
	// BootID names the boot this process runs in; nil asks the kernel.
	BootID func() string
}

// OSUpgradeResult says what the run did. Done is false for a set whose version is the one installed already.
type OSUpgradeResult struct {
	Version        uint64
	Done           bool
	RebootRequired bool
	// NotePending is set when the audit note os.upgraded could not be written: the set is installed, and the command says so and exits 4.
	NotePending bool
	// StackDown is set when the set is installed but the panel's unit did not start again after it.
	StackDown bool
}

// osStageName are the only names a set may hold: the script, the package list and the packages. A set with another file is refused
// whole, since root runs what is in it.
func osStageName(name string) bool {
	if name == "apply-debs.sh" || name == "packages.txt" {
		return true
	}
	d, f := path.Split(name)
	return d == "debs/" && strings.HasSuffix(f, ".deb") && f != ".deb"
}

// osRebootLine is what apply-debs.sh prints when the installed packages asked for a reboot.
const osRebootLine = "ctrlz-install: reboot_required"

// OSUpgrade installs an os_debs set on this host. An error of the script is an *OSError when it has an exit code of its own.
func OSUpgrade(ctx context.Context, c OSUpgradeConfig) (OSUpgradeResult, error) {
	root, err := trust.ReadRootFile(filepath.Join(c.TrustDir, trust.RootFile))
	if err != nil {
		return OSUpgradeResult{}, errors.New("the root of trust cannot be read: is this host installed?")
	}
	vers, err := trust.ReadVersions(c.TrustDir)
	if err != nil {
		return OSUpgradeResult{}, errors.New("versions.json cannot be read")
	}
	now := appclock.Now
	if c.Now != nil {
		now = c.Now
	}
	base := filepath.Join(c.StateDir, "os")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return OSUpgradeResult{}, err
	}
	// Half-made copies of a cut run go before anything is unpacked, since on a full disk they are the room this run needs.
	sweepOSCopies(base)
	tmp, err := os.MkdirTemp(base, ".new-*")
	if err != nil {
		return OSUpgradeResult{}, osDiskError(base, err)
	}
	defer os.RemoveAll(tmp) // nothing to remove once the copy has taken its name
	m, err := readOSSet(c.Archive, tmp, root, now().Unix(), vers.OSDebs)
	if err != nil {
		return OSUpgradeResult{}, err
	}
	// With --repair the set that is installed runs again: the script then finishes what a later cut left and installs nothing else.
	if m.Version == vers.OSDebs && !c.Repair {
		fmt.Fprintf(c.Out, "os upgrade: version %d is installed already; nothing to do\n", m.Version)
		// The run that installed it may have left the panel down.
		down, err := c.startOwed(ctx)
		if err != nil {
			return OSUpgradeResult{}, err
		}
		return OSUpgradeResult{Version: m.Version, StackDown: down}, nil
	}
	plan, err := c.plan(ctx, tmp, m)
	if err != nil {
		return OSUpgradeResult{}, err
	}
	switch {
	case c.Approve != nil:
		if err := c.Approve(plan); err != nil {
			return OSUpgradeResult{}, err
		}
	case len(plan.Docker) > 0:
		return OSUpgradeResult{}, errors.New("the set would restart Docker, and nobody was asked: nothing was changed")
	}
	// What stands under a version's name may be what another apt is reading, from the commands an earlier run printed.
	if err := c.awaitDpkg(ctx); err != nil {
		return OSUpgradeResult{}, err
	}
	moves, err := c.judgeAgain(ctx, tmp, m, plan)
	if err != nil {
		return OSUpgradeResult{}, err
	}
	name := strconv.FormatUint(m.Version, 10)
	dir := filepath.Join(base, name)
	if err := replaceOSCopy(tmp, dir); err != nil {
		return OSUpgradeResult{}, osDiskError(base, err)
	}
	// The copies of earlier sets that did not install are superseded by this one, which has verified.
	pruneOSCopies(base, name)
	// Before the run is recorded: a Docker update whose restart of the panel could not be noted does not start.
	note, err := c.noteStack(ctx, moves)
	if err != nil {
		return OSUpgradeResult{}, err
	}

	started := now()
	// The row exists before apt starts (10.9 item 7: a run is written at its start and at its end), so a run that is killed or hangs inside
	// the script is still on the page, as a run that has not ended, and the end row of a later run is the one the watch judges.
	runID := newRunID()
	c.record(ctx, runID, opsrec.StateRunning, started, started, "", false, m.Version)
	if err := ctx.Err(); err != nil {
		// Nothing ran, so a note this run made says nothing: left, it would start a panel the operator stops later.
		if note.made {
			c.dropNote()
		}
		c.record(context.WithoutCancel(ctx), runID, opsrec.StateFailed, started, now(), "interrupted", false, m.Version)
		return OSUpgradeResult{}, err
	}
	// From here the host changes, and the end of the command no longer ends the run: hostexec kills `sh` on a cancel, which would leave
	// apt going with nobody to say what came of it.
	ctx = context.WithoutCancel(ctx)
	// Deferred so that it is the last thing said, whatever became of the script and of the record.
	if moves && !note.start {
		defer c.sayPanelDown(ctx)
	}
	args := []string{filepath.Join(dir, "apply-debs.sh"), "os", "--stage", dir}
	if c.Repair {
		args = append(args, "--repair")
	}
	// The script is the one inside the signed set, as the nodes run theirs.
	out, runErr := c.Run.Run(ctx, "sh", args...)
	reboot := c.printScript(out)
	// The panel comes back before anything more is asked of it: the record and the note below go through its admin container.
	var stackErr error
	if note.start {
		stackErr = c.startStack(ctx)
	}
	if runErr != nil {
		failure := osFailure(runErr, c.command(), c.Repair)
		c.record(ctx, runID, opsrec.StateFailed, started, now(), osErrorWord(failure), false, m.Version)
		if stackErr != nil {
			fmt.Fprintf(c.Out, "os upgrade: %v\n", stackErr)
		}
		return OSUpgradeResult{}, failure
	}
	if err := trust.UpdateVersions(c.TrustDir, func(v *trust.Versions) {
		v.OSDebs = m.Version
		v.RebootRequired = v.RebootRequired || reboot
	}); err != nil {
		c.record(ctx, runID, opsrec.StateFailed, started, now(), "failed", reboot, m.Version)
		return OSUpgradeResult{}, err
	}
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintf(c.Out, "os upgrade: the copy of the set could not be removed: %v\n", err)
	}
	fmt.Fprintf(c.Out, "os upgrade: version %d installed\n", m.Version)
	if reboot {
		fmt.Fprintln(c.Out, "os upgrade: a reboot is needed; none is made")
	}
	c.record(ctx, runID, opsrec.StateOK, started, now(), "", reboot, m.Version)
	res := OSUpgradeResult{Version: m.Version, Done: true, RebootRequired: reboot, StackDown: stackErr != nil}
	if c.Rec != nil {
		if err := c.Rec.NoteErr(ctx, EventOSUpgraded, map[string]string{"reboot_required": strconv.FormatBool(reboot)}); err != nil {
			fmt.Fprintf(c.Out, "os upgrade: the audit note was not written: %v\n", err)
			res.NotePending = true
		}
	}
	return res, nil
}

// printScript shows what the script says on standard output, its list of packages the host holds newer among it, and says whether it
// asked for a reboot. Only the script's own lines are shown: they all start with its name.
func (c OSUpgradeConfig) printScript(out []byte) (reboot bool) {
	for _, line := range bytes.Split(out, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("ctrlz-install: ")) {
			continue
		}
		if strings.TrimSpace(string(line)) == osRebootLine {
			reboot = true
		}
		fmt.Fprintf(c.Out, "%s\n", line)
	}
	return reboot
}

// EventOSUpgraded is the audit event of a good os run.
const EventOSUpgraded = "os.upgraded"

// record sends the row of the run, the same id each time: a row that is running is replaced by its end (9.1). A record that cannot be sent
// is told and never changes the result of an install that already happened: the recorder keeps it and the admin container takes it later.
func (c OSUpgradeConfig) record(ctx context.Context, runID string, state opsrec.State, started, finished time.Time, errWord string, reboot bool, version uint64) {
	// manifest_version is what the worker folds into update_status.active_version of the os class (T-360), so a good run names its set.
	d := opsrec.UpgradeDetail{Class: "os", Steps: map[string]string{}, Error: errWord, RebootRequired: reboot, ManifestVersion: int64(version)}
	if err := recordUpgradeRun(ctx, c.Rec, runID, opsrec.KindUpgrade, state, started, finished, d); err != nil {
		fmt.Fprintf(c.Out, "os upgrade: the record of this run was not sent: %v\n", err)
	}
}

// readOSSet reads the archive through ReadArchive into dir (an os.Root of it), writing only the names osStageName accepts.
func readOSSet(archive, dir string, root *signv1.Root, now int64, highest uint64) (*signv1.Manifest, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, errors.New("the file is not readable")
	}
	defer f.Close()
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	m, err := manifest.ReadArchive(f, root, signv1.Kind_KIND_OS_DEBS, now, func(signv1.Kind) uint64 { return highest },
		func(name string, _ uint64) (io.WriteCloser, error) {
			if name == manifest.ArchiveManifestName {
				return bundleDiscard{}, nil
			}
			if !fs.ValidPath(name) || !osStageName(name) {
				return nil, errOSSetFile
			}
			if d := path.Dir(name); d != "." {
				if err := r.MkdirAll(d, 0o700); err != nil {
					return nil, err
				}
			}
			return r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		})
	if err != nil {
		if errors.Is(err, errOSSetFile) {
			return nil, err
		}
		if errors.Is(err, syscall.ENOSPC) {
			return nil, osDiskError(dir, err)
		}
		return nil, errors.New(bundleClassify(err))
	}
	return m, nil
}

// osDiskError names a full disk for what it is: it is the one failure here that the operator mends and runs again.
func osDiskError(dir string, err error) error {
	if errors.Is(err, syscall.ENOSPC) {
		return fmt.Errorf("there is no space left for the set under %s: free some and run the command again; nothing was changed", filepath.Dir(dir))
	}
	return err
}

var errOSSetFile = errors.New("the set holds a file other than apply-debs.sh, packages.txt and debs/*.deb")
