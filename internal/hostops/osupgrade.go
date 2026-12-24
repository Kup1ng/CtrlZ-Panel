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
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// `ctrlz os upgrade FILE` (p7-admin-ops 10.9 item 10, p6-ops 9.7 and the os part of 7.3): the panel host takes the same signed os_debs set
// the nodes take, through the same script. The set is checked by ReadArchive against the installed root, staged under a directory
// of root's, and installed by `apply-debs.sh os --stage DIR` of the signed set. The release tree has no part in it: an os set has no
// rollback, and the script's own dry run that may remove nothing is the guard.

// OSUpgradeConfig is what the command reads and runs.
type OSUpgradeConfig struct {
	Archive  string
	TrustDir string // /etc/ctrlz/trust
	StateDir string // /var/lib/ctrlz-host
	Now      func() time.Time
	// Run starts `sh`, the only program this command needs (hostexec lists it).
	Run Runner
	Out io.Writer
	// Rec takes the run row and the audit note (10.9 items 7 and 9); nil records nothing, which only a test does.
	Rec UpgradeRecorder
}

// OSUpgradeResult says what the run did. Done is false for a set whose version is the one installed already.
type OSUpgradeResult struct {
	Version        uint64
	Done           bool
	RebootRequired bool
	// NotePending is set when the audit note os.upgraded could not be written: the set is installed, and the command says so and exits 4.
	NotePending bool
}

// osStageFiles are the only names a set may hold: the script, the package list and the packages. A set with another file is refused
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

// OSUpgrade installs an os_debs set on this host.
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
	// A directory an earlier run left is a set no one finished: it is never reused, since nothing says what stopped it.
	if ents, err := os.ReadDir(base); err == nil {
		for _, e := range ents {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
	tmp, err := os.MkdirTemp(base, ".unpack-*")
	if err != nil {
		return OSUpgradeResult{}, err
	}
	defer os.RemoveAll(tmp)
	m, err := readOSSet(c.Archive, tmp, root, now().Unix(), vers.OSDebs)
	if err != nil {
		return OSUpgradeResult{}, err
	}
	if m.Version == vers.OSDebs {
		fmt.Fprintf(c.Out, "os upgrade: version %d is installed already; nothing to do\n", m.Version)
		return OSUpgradeResult{Version: m.Version}, nil
	}
	dir := filepath.Join(base, fmt.Sprint(m.Version))
	if err := os.Rename(tmp, dir); err != nil {
		return OSUpgradeResult{}, err
	}
	defer os.RemoveAll(dir)
	// The script is the one inside the signed set, as the nodes run theirs.
	started := now()
	// The row exists before apt starts (10.9 item 7: a run is written at its start and at its end), so a run that is killed or hangs inside
	// the script is still on the page, as a run that has not ended, and the end row of a later run is the one the watch judges.
	runID := newRunID()
	c.record(ctx, runID, opsrec.StateRunning, started, started, "", false, m.Version)
	out, err := c.Run.Run(ctx, "sh", filepath.Join(dir, "apply-debs.sh"), "os", "--stage", dir)
	if err != nil {
		c.record(context.WithoutCancel(ctx), runID, opsrec.StateFailed, started, now(), "failed", false, m.Version)
		return OSUpgradeResult{}, fmt.Errorf("the packages did not install: %w", err)
	}
	reboot := false
	for _, line := range bytes.Split(out, []byte("\n")) {
		if strings.TrimSpace(string(line)) == osRebootLine {
			reboot = true
		}
	}
	if err := trust.UpdateVersions(c.TrustDir, func(v *trust.Versions) {
		v.OSDebs = m.Version
		v.RebootRequired = v.RebootRequired || reboot
	}); err != nil {
		c.record(context.WithoutCancel(ctx), runID, opsrec.StateFailed, started, now(), "failed", reboot, m.Version)
		return OSUpgradeResult{}, err
	}
	fmt.Fprintf(c.Out, "os upgrade: version %d installed\n", m.Version)
	if reboot {
		fmt.Fprintln(c.Out, "os upgrade: a reboot is needed; none is made")
	}
	c.record(ctx, runID, opsrec.StateOK, started, now(), "", reboot, m.Version)
	res := OSUpgradeResult{Version: m.Version, Done: true, RebootRequired: reboot}
	if c.Rec != nil {
		if err := c.Rec.NoteErr(ctx, EventOSUpgraded, map[string]string{"reboot_required": strconv.FormatBool(reboot)}); err != nil {
			fmt.Fprintf(c.Out, "os upgrade: the audit note was not written: %v\n", err)
			res.NotePending = true
		}
	}
	return res, nil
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
		return nil, errors.New(bundleClassify(err))
	}
	return m, nil
}

var errOSSetFile = errors.New("the set holds a file other than apply-debs.sh, packages.txt and debs/*.deb")
