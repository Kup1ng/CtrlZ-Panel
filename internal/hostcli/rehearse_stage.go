package hostcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostexec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The rehearsal of a release that is not the installed one (p7-admin-ops 9.10: the machine is bare, or runs another release). The release file is
// unpacked by the install tree's own Stage (the same ReadArchive, signature, expiry and file checks as `ctrlz upgrade`), checked once more by
// VerifyKept, and its images are loaded with the load that the restore's switch and the rollback use. It goes into a tree of its own below the ops
// directory, never under /opt/ctrlz: the link `current`, `versions.json` and the releases the live stack may need for a rollback are not touched, and
// a machine that had no panel before has none after. The scripts of the rehearsal (host-backup.sh, host-rehearsal.sh) then run from that tree.

// rehearsalReleaseDir is the tree below the ops directory that a rehearsal stages into; every start of a rehearsal and `restore cleanup` remove it.
const rehearsalReleaseDir = "rehearsal-release"

// errStagedSeveralReleases says the staged tree holds more than one release folder. A stage never makes such a tree, no script of it can be picked, and ctrlz-host
// removes none of it, so the operator has to look at it (JN6-2); `restore cleanup` would only say the same again.
var errStagedSeveralReleases = errors.New("the staged tree holds more than one release")

// errStagedRestoreOpen says an open restore owns the recovery container and the WAL feed, so the rig sweep leaves them, and the staged tree with them (JNS4-2).
var errStagedRestoreOpen = errors.New("a restore is open, so the rehearsal's own database or ClickHouse and the staged release that can remove them is kept")

// severalReleasesHint is said for errStagedSeveralReleases in place of "run restore cleanup", which cannot help there.
func severalReleasesHint(ops string) string {
	return "inspect " + filepath.Join(ops, rehearsalReleaseDir) + ", take the rig down with the scripts/host-rehearsal.sh teardown of the release that made it, and remove the folder by hand; ctrlz-host will not"
}

// RehearsalStage is what the stage needs of the command line.
type RehearsalStage struct {
	File, RootFile, RootHash string
	// Tag is the release name the file's manifest carries; BaseRelease is the release of the base the rehearsal restores.
	Tag, BaseRelease string
	// Bare says the machine has no panel: its rig runs check 7 in a ClickHouse of its own, so the release has to carry that (requireCHRig).
	Bare bool
	// PGData is the live data directory the sweep of a left rig looks under; empty is restore.DefaultPGData. Only a test sets it, so that the scratch sweep of a
	// non-root runner does not reach /var/lib/docker (JN8-1, the same seam as RestoreDeps.PGData).
	PGData string
}

// StagedRelease is a release made ready for a rehearsal: Dir holds scripts/ and deploy/ of that release. Remove takes the tree away again.
type StagedRelease struct {
	Dir    string
	Remove func()
}

// readRehearsalRoot reads the root that the file is judged by. It is the file named by --root-file, or the installed one; its hash is the one the owner typed, so
// a root file that was swapped is refused whichever place it came from, as at install.
func readRehearsalRoot(e Env, rootFile, rootHash string) (*signv1.Root, error) {
	path := rootFile
	if path == "" {
		path = filepath.Join(e.TrustDir, trust.RootFile)
	}
	f, err := os.Open(path)
	if err != nil {
		if rootFile == "" {
			return nil, errors.New("there is no installed root file on this host: give --root-file FILE")
		}
		return nil, errors.New("--root-file is not readable")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil, errors.New("the root file is not readable")
	}
	if err := checkRootHash(b, rootHash); err != nil {
		return nil, err
	}
	root, err := trust.DecodeRoot(b)
	if err != nil {
		return nil, errors.New("the root file is not a root")
	}
	if err := trust.CheckNotLab(root, e.AllowLab); err != nil {
		return nil, errors.New("this root holds the keys of the lab test root")
	}
	// On a host that has a root, --root-file is only the same root again. The hash typed by the operator proves the operator got the file they were handed,
	// not that the host trusts it, and a self-made root can claim any version; a release signed by it would run its scripts as root on the live server
	// (JR2-SEC-3). A newer root is installed first with `ctrlz-host root install`, which proves it against the installed chain; a bare machine has no
	// root, and the hash is then the only anchor it can have.
	if rootFile != "" {
		cur, cerr := trust.ReadRootFile(filepath.Join(e.TrustDir, trust.RootFile))
		switch {
		case cerr == nil && cur.Version > root.Version:
			// A rotation may have retired the keys of an older root because they leaked: a root older than the installed one judges nothing (as at install).
			return nil, fmt.Errorf("the root file given is older (version %d) than the installed one (version %d)", root.Version, cur.Version)
		case cerr == nil && !proto.Equal(cur, root):
			return nil, fmt.Errorf("the root file given (version %d) is not the installed root (version %d): install the rotation with ctrlz-host root install first, or leave --root-file out", root.Version, cur.Version)
		case cerr != nil && !errors.Is(cerr, os.ErrNotExist):
			return nil, errors.New("the installed root file cannot be read, so --root-file cannot be compared with it")
		}
	}
	return root, nil
}

// stageRehearsalRelease is the real stage. Every step that can refuse runs before anything is loaded into Docker, and the tree goes again on any refusal.
func stageRehearsalRelease(ctx context.Context, e Env, bd BackupDeps, in RehearsalStage) (StagedRelease, error) {
	root, err := readRehearsalRoot(e, in.RootFile, in.RootHash)
	if err != nil {
		return StagedRelease{}, err
	}
	// "The release that the base names, or a later one" (9.10): the same older-than-base rule as the restore's switch, in the same words.
	if in.BaseRelease == "" {
		return StagedRelease{}, hostops.ErrBaseReleaseUnknown
	}
	c, err := release.CompareVersions(in.Tag, in.BaseRelease)
	if err != nil {
		return StagedRelease{}, fmt.Errorf("the release name is not a release name: %w", err)
	}
	if c < 0 {
		return StagedRelease{}, hostops.ErrReleaseOlderThanBase
	}
	dir := filepath.Join(bd.Paths.Ops, rehearsalReleaseDir)
	// What a killed rehearsal left goes first, rig before tree: the tree holds the only script that can take the rig of a machine with no panel down, and the rig
	// holds the decrypted database and analytics. Every refusal below this point would otherwise leave the rig with no script to remove it, and no ctrlz-host command
	// could (JNS5-1). A rig that is still there refuses the stage and keeps the tree for `restore cleanup`.
	pgdata := restore.DefaultPGData
	if in.PGData != "" {
		pgdata = in.PGData
	}
	rh := &restore.RealHost{PGData: pgdata, Run: bd.Run, Ops: bd.Paths.Ops}
	if rerr := sweepStagedRig(ctx, rh, bd); rerr != nil {
		if errors.Is(rerr, errStagedSeveralReleases) {
			return StagedRelease{}, fmt.Errorf("%w; the new stage is refused: %s", rerr, severalReleasesHint(bd.Paths.Ops))
		}
		return StagedRelease{}, fmt.Errorf("%w; the new stage is refused until `ctrlz-host restore cleanup` has taken it down", rerr)
	}
	if err := removeStagedRelease(ctx, e, bd); err != nil { // what a killed rehearsal left, its image tags too
		return StagedRelease{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return StagedRelease{}, err
	}
	// The tree goes with the image tags the stage loaded (JR2-SEC-2). The context of the run may be the very thing that ended, so the removal has its own.
	remove := func() {
		rctx, cancel := context.WithTimeout(context.Background(), imageRemoveTimeout)
		defer cancel()
		_ = removeStagedRelease(rctx, e, bd)
	}
	tree := hostops.ReleaseTree{Opt: dir, Trust: filepath.Join(dir, "trust"), Root: root}
	// highest is 0: a rehearsal runs nothing on the host's own stack, so the anti-rollback floor of the live host has nothing to guard here.
	k, err := tree.Stage(in.File, root, e.Now().Unix(), 0)
	if err != nil {
		remove()
		return StagedRelease{}, err
	}
	if k.Name != in.Tag {
		remove()
		return StagedRelease{}, errors.New("the release file does not hold the release its manifest names")
	}
	if err := tree.VerifyKept(k); err != nil {
		remove()
		return StagedRelease{}, err
	}
	// The rig runs this release's own scripts, and an older release has none of the rehearsal: refused here, before GiB of images are loaded into the host's
	// Docker and stay there (J6).
	if err := requireRehearsalScripts(k.Dir, in.Tag); err != nil {
		remove()
		return StagedRelease{}, err
	}
	if in.Bare {
		if err := requireCHRig(ctx, bd.Run, k.Dir, in.Tag); err != nil {
			remove()
			return StagedRelease{}, err
		}
	}
	// What the load will leave in Docker is written down first, so a stage that is killed in the middle of it, or an exit that cannot reach Docker, still
	// leaves the list for the next stage and `restore cleanup` (JR2-SEC-2).
	live := hostops.ReleaseTree{Opt: opsEnv(e).Paths.Opt}
	tags, terr := hostops.UnkeptImageTags(k.Dir, live)
	if terr != nil {
		remove()
		return StagedRelease{}, errors.New("the kept releases of this host cannot be read, so what the stage would leave in Docker cannot be told")
	}
	if err := os.WriteFile(filepath.Join(dir, stagedImagesFile), []byte(strings.Join(tags, "\n")+"\n"), 0o600); err != nil {
		remove()
		return StagedRelease{}, err
	}
	// The verbs `load` and `image-id` of the staged release's own host-compose.sh: the machine may have no installed release to take them from.
	compose := hostexec.Compose{Run: bd.Run, Script: filepath.Join(k.Dir, "scripts", "host-compose.sh")}
	if err := hostops.LoadReleaseImages(ctx, compose, k); err != nil {
		remove()
		return StagedRelease{}, err
	}
	return StagedRelease{Dir: k.Dir, Remove: remove}, nil
}

// requireRehearsalScripts says whether the release tree carries what the rig runs from it: scripts/host-rehearsal.sh (new with the rehearsal rig of 9.10) and
// the host-backup.sh of the scratch verbs. A release built before them cannot be rehearsed by this tool, and the answer comes from the first look and not
// from the first verb the rig calls.
func requireRehearsalScripts(dir, tag string) error {
	for _, name := range []string{"host-rehearsal.sh", "host-backup.sh"} {
		fi, err := os.Lstat(filepath.Join(dir, "scripts", name))
		if err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("release %s has no scripts/%s: it is older than the rehearsal rig, so this tool cannot rehearse it; rehearse a release that carries the rig", tag, name)
		}
	}
	return nil
}

// requireCHRig asks the staged release's own host-rehearsal.sh whether its rig can run check 7 in a ClickHouse of its own (the verb `caps` names `clickhouse`).
// A machine with no panel has no live ClickHouse to stage in, and a release built before the rig has neither the verb nor the answer, so it is refused here, before
// its images are loaded (J4, 9.13 item 20). The same release can still be rehearsed on a server that has a panel.
func requireCHRig(ctx context.Context, run hostops.Runner, dir, tag string) error {
	out, err := run.Run(ctx, "sh", filepath.Join(dir, "scripts", "host-rehearsal.sh"), "caps")
	if err == nil {
		for _, w := range strings.Fields(string(out)) {
			if w == "clickhouse" {
				return nil
			}
		}
	}
	return fmt.Errorf("release %s is older than the bare-machine rig, which restores the ClickHouse set into a ClickHouse of its own: rehearse it on the live server with --here, or rehearse a release that carries the rig", tag)
}

// stagedImagesFile is the list, one tag a line, of the image tags that the stage loaded and no kept release names. It is inside the staged tree, so it lives and
// dies with it.
const stagedImagesFile = "images-to-remove"

// imageRemoveTimeout bounds the removal of the tags of a rehearsal; docker image rm of a few images is quick, and a hung docker must not hold the exit.
const imageRemoveTimeout = 2 * time.Minute

// stagedImagesPending keeps, outside the staged tree, the tags that a removal could not take (JNS2-1). The tree goes in every case, and its list with it, so a tag
// that stayed would otherwise be known to nobody; the next stage, `restore cleanup` and the nightly run read this file and try again.
const stagedImagesPending = "rehearsal-images-pending"

// removeStagedRelease takes away the tree of a rehearsal that ended or was killed (`restore cleanup`, the start of the next stage) and the image tags its stage
// loaded into Docker. The tags matter: a tag left behind makes a later `ctrlz upgrade` or `restore full --release` of a rebuilt release of the same name stop at
// the image load (JR2-SEC-2). The tags go first, by the verb the upgrade removes its own images with, run from the release in use. A tag that a running container
// uses is left by docker and is not an error. The host lock the caller holds keeps a rehearsal from running meanwhile. Tags that could not be removed are named
// on standard output and kept in <ops>/rehearsal-images-pending for the next try, before the tree is removed.
func removeStagedRelease(ctx context.Context, e Env, bd BackupDeps) error {
	dir := filepath.Join(bd.Paths.Ops, rehearsalReleaseDir)
	pending := filepath.Join(bd.Paths.Ops, stagedImagesPending)
	var tags []string
	seen := map[string]bool{}
	for _, f := range []string{filepath.Join(dir, stagedImagesFile), pending} {
		if raw, err := os.ReadFile(f); err == nil {
			for _, t := range strings.Fields(string(raw)) {
				if !seen[t] {
					seen[t] = true
					tags = append(tags, t)
				}
			}
		}
	}
	if len(tags) > 0 {
		if stay := removeStagedImages(ctx, e, bd, tags); len(stay) > 0 {
			if err := os.WriteFile(pending, []byte(strings.Join(stay, "\n")+"\n"), 0o600); err != nil {
				fmt.Fprintln(e.Stdout, "the tags of the rehearsal that stay could not be written down; remove them with docker if a rebuilt release of the same name is ever loaded here")
			}
		} else if err := os.Remove(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(e.Stdout, "the list of the tags that stayed could not be removed")
		}
	}
	return os.RemoveAll(dir)
}

// removeStagedImages runs image-rm for the tags and returns the ones that stay on the host: all of them when the kept releases cannot be read or no installed
// release can run the verb (the operator then removes them with docker if a rebuilt release of the same name is ever loaded there), and none when the verb ran.
// The tags are named in every case, so the operator is never left with a list that no one has.
func removeStagedImages(ctx context.Context, e Env, bd BackupDeps, tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	o := opsEnv(e)
	// The list was made when the stage ran. A release that became kept since (an upgrade or `restore full --release` of the very release that was rehearsed)
	// may now run on these tags, so what a kept release names is dropped again here, and if the host cannot say, nothing is removed (JR3-SEC-1).
	left, kerr := hostops.DropKeptImageTags(tags, hostops.ReleaseTree{Opt: o.Paths.Opt})
	if kerr != nil {
		fmt.Fprintf(e.Stdout, "the images of the rehearsal stay on this machine (the kept releases cannot be read, so which tags are free cannot be told): %s\n", strings.Join(tags, " "))
		return tags
	}
	if tags = left; len(tags) == 0 {
		return nil
	}
	cur, err := hostops.ReleaseTree{Opt: o.Paths.Opt}.Current()
	if err != nil || cur == "" {
		fmt.Fprintf(e.Stdout, "the images of the rehearsal stay on this machine (no installed release to remove them from): %s\n", strings.Join(tags, " "))
		return tags
	}
	script := hostops.UpgradeScript{Run: bd.Run, Dir: o.Paths.HostTool.StateDir}
	if err := script.Do(ctx, "image-rm", filepath.Join(o.Paths.Opt, "releases", cur), tags...); err != nil {
		fmt.Fprintf(e.Stdout, "the images of the rehearsal were not all removed: %s\n", strings.Join(tags, " "))
		return tags
	}
	return nil
}

// useStagedScripts points h at the scripts of the tree a rehearsal staged, when that tree is whole (JNS3-2). The rig of a rehearsal of another release, and the one of a
// machine with no panel, was made by that tree's host-rehearsal.sh and is taken down by it: the installed release may not have the verb (it is older) or may not exist
// (a bare machine has no /opt/ctrlz/current), and the tree is the only copy of the script that made the containers. The files were verified when the tree was staged and
// lie in the ops directory, which only root writes. It reports whether h was changed; a tree that a kill cut in the middle of its staging has no such scripts and changes nothing.
//
// The scripts are where ReleaseTree.Stage put the release, <ops>/rehearsal-release/releases/<tag>, the same folder the rehearsal ran them from (JNS4-1). The stage empties
// the tree first, so there is one release folder; with several the tree is not the one a stage made, no script can be told from another, and the error keeps the tree.
func useStagedScripts(ops string, h *restore.RealHost) (bool, error) {
	releases := filepath.Join(ops, rehearsalReleaseDir, "releases")
	entries, err := os.ReadDir(releases)
	if err != nil {
		return false, nil // no tree, or one a kill cut before the release was put in place
	}
	var dir string
	for _, en := range entries {
		// A name that is not a release name (the unpack's temporary folder) and a link are not a staged release.
		if _, perr := release.ParseVersion(en.Name()); perr != nil || !en.IsDir() {
			continue
		}
		if dir != "" {
			return false, errStagedSeveralReleases
		}
		dir = filepath.Join(releases, en.Name())
	}
	if dir == "" {
		return false, nil
	}
	backupSh := filepath.Join(dir, "scripts", "host-backup.sh")
	rehearsalSh := filepath.Join(dir, "scripts", "host-rehearsal.sh")
	for _, p := range []string{backupSh, rehearsalSh} {
		if st, lerr := os.Lstat(p); lerr != nil || !st.Mode().IsRegular() {
			return false, nil
		}
	}
	h.Script, h.RehearsalScript = backupSh, rehearsalSh
	h.ConfDir = filepath.Join(dir, "deploy", "compose", "postgres")
	return true, nil
}

// sweepStagedRig takes down the rig that a killed rehearsal left, with the scripts of the tree that made it, and says nil when no rig is left or the teardown held
// (JNS3-2, JNS5-1). A non-nil error means the rig may still be there: the tree is the only copy of the script that can take it down on a machine with no panel, and
// the rig holds the decrypted database and analytics, so the caller must keep the tree. Both `restore cleanup` and the start of the next stage call it, and h is pointed
// at the tree's scripts when it returns, which the scratch sweep after it relies on. The errors name the cause and end without a hint, which each caller adds.
func sweepStagedRig(ctx context.Context, h *restore.RealHost, bd BackupDeps) error {
	staged, terr := useStagedScripts(bd.Paths.Ops, h)
	if terr != nil {
		// More than one release folder: not a tree a stage made, and no script can be picked. It stays for the operator.
		return fmt.Errorf("%w, so it is kept and no rehearsal rig was taken down", terr)
	}
	if !staged {
		return nil // no tree, or one a kill cut before its scripts were in place: no rig of this tree
	}
	// The sweep stops the recovery container and the WAL feed too, which an open restore owns: SweepScratch leaves them alone then, and so does this (JNS4-2).
	if open, _ := hostlock.RestoreOpen(restore.Path(bd.Paths.Ops)); open {
		return errStagedRestoreOpen
	}
	if serr := h.SweepRehearsal(ctx); serr != nil {
		return errors.New("the rehearsal's own database or ClickHouse could not be removed, so the staged release that can remove it is kept")
	}
	return nil
}
