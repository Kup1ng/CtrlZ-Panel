package hostops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// `ctrlz upgrade FILE` and `ctrlz rollback` (p7-admin-ops 10.9 items 4 and 5). The nodes go first and the panel last (SC 8a.9): the panel
// serves their configuration, so a node on the new release works with the old panel, and the way back stays open until the panel moves.
// Every step reads upgrade.json first and writes it after, so a run killed anywhere and started again with the same file goes on from the
// step it had reached; nothing here is a secret, and no step prints one.

// Exit codes of `ctrlz upgrade` and `ctrlz rollback`.
const (
	UpgradeOK            = 0
	UpgradeFailed        = 1
	UpgradeNotesPending  = 4 // done, and an audit note could not be written: the next run of the command writes it
	UpgradeStoppedAtNode = 6 // a node did not take the version: the panel is unchanged and the target stays in place
	UpgradeRolledBack    = 7 // step 5 or 6 failed and the previous release is in use again, healthy
	UpgradeWayBackClosed = 8 // the upgrade failed and the previous release cannot be put back: the restore line is printed
	UpgradeRefused       = 9 // the preflight refused, nothing changed
)

// UpgradeHandedOver is not an exit code: the run is the unit's now, and the caller shows it (10.11.2).
const UpgradeHandedOver = -1

// The audit events of the run (internal/auth/audit/p7upgrade.go).
const (
	EventReleaseUpgraded   = "release.upgraded"
	EventReleaseRolledBack = "release.rolled_back"
)

// The 14 days inside which a restore from a backup is open (p7-admin-ops 9.5).
const restoreWindow = 14 * 24 * time.Hour

// UpgradeScripter runs a verb of host-upgrade.sh on a release directory. UpgradeScript is the real one.
type UpgradeScripter interface {
	Do(ctx context.Context, verb, releaseDir string, args ...string) error
}

// UpgradeEnv is everything the run touches. A nil seam is a bug of the caller, except where said.
type UpgradeEnv struct {
	Tree  ReleaseTree
	Root  *signv1.Root
	State UpgradeStateStore
	// Paths names the places ApplyHost writes and the directories whose free space is judged; SecretsDir holds kek_root.
	Paths      HostPaths
	Srv        string
	SecretsDir string

	Now     func() time.Time
	Out     io.Writer
	Compose Composer
	Script  UpgradeScripter
	Admin   NodeAdmin
	Clock   NodeClock
	Rec     UpgradeRecorder
	// Backup makes the base, clickhouse or secrets run of B6 in this process, under the lock this command holds, and verifies it.
	Backup func(ctx context.Context, kind opsrec.Kind) error
	// BackupReady judges the repository for the preflight: initialised, a wal line under 10 minutes old, and a base object.
	BackupReady func(ctx context.Context) error
	FreeGiB     func(path string) (int64, error)
	Bundles     BundleStep
	ApplyHost   func(ctx context.Context, in ApplyHostInput) error
	Run         Runner
	Health      HealthEnv
	// HubPin reads the pin the hub wrote, from the release directory whose stack is up; nil leaves Health.HubPin as given.
	HubPin func(ctx context.Context, releaseDir string) ([]byte, error)
	// PSQL runs SQL as the superuser over the socket (the psql verb of host-backup.sh) and returns the rows, `|` between fields.
	PSQL func(ctx context.Context, sql string) (string, error)
	// Confirm asks the operator a yes or no question of the run (the skipped nodes); nil answers no.
	Confirm func(question string) (bool, error)
	// Umask sets the process umask and returns the old one; nil is the system call. A test gives its own.
	Umask func(mask int) int
	// Unit is the unit of the run (10.11): the command hands an opened run to it. Nil runs the steps in this process.
	Unit UpgradeUnit
	// BootID names the boot this process runs in; nil asks the kernel.
	BootID func() string
}

// UpgradeConfig is the command line.
type UpgradeConfig struct {
	Archive   string
	NodesOnly bool
	Skip      []string
	// NoWitness are nodes whose resolving is not taken as showing that the outside is reachable (10.12.1).
	NoWitness []string
	// Yes answers the questions of the run (--yes), as it does the first one the command line asks.
	Yes bool
}

func (e UpgradeEnv) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

// sayWhy prints what held a run back at its nodes, under the line that names the refusal or the stop.
func (e UpgradeEnv) sayWhy(s *NodeStop) {
	for _, line := range s.Why {
		e.say("%s", line)
	}
	if w := s.witness; w != nil {
		e.say("  when node %s is the one that is wrong (faulty, not to be trusted, or resolving by a path the others do not have), run the command again with --no-witness %s. A node that restarted a short while ago may still show paths it has not checked: waiting some minutes and typing the same command again is enough then", w.Name, w.ID)
	}
}

// umask022 sets the process umask to 022 and returns the function that puts the old one back. The files the run writes outside the unpack
// (ApplyHost's units and tool, the secrets) are read by services that are not root, so a root whose umask is 027 or 077 must not narrow them.
func (e UpgradeEnv) umask022() func() {
	set := e.Umask
	if set == nil {
		set = osUmask
	}
	old := set(0o022)
	return func() { set(old) }
}

// hashFile is the SHA-256 of the release file, which names the run. It reads the open file, so the unpack that follows reads the same
// file and can check that it still has the bytes that were hashed.
func hashFile(f *os.File) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", errors.New("the release file is not readable")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sameIDs says two lists name the same set of ids.
func sameIDs(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// refusal is a preflight word, exit 9, nothing recorded and nothing changed.
type refusal struct{ word, detail string }

func (r *refusal) Error() string { return r.word + ": " + r.detail }

type upgradeRun struct {
	env     UpgradeEnv
	cfg     UpgradeConfig
	st      *UpgradeState
	target  KeptRelease
	current KeptRelease
	started time.Time
	minCode int64
	// job is set in the process of the unit, which leaves no run stopped with the panel down (10.11.4). pinTried says the pin of the
	// running hub was asked for in this process.
	job      bool
	pinTried bool
	// takenUp says the run was cut and this process took it up, so no preflight of its own stands behind a raise (pairCheck).
	takenUp bool
	// holder is set for the upgrade that a rollback closed and carries in its own state (UpgradeState.Closed): what is sent of that run is
	// marked on disk as a part of the holder, never in its place.
	holder *UpgradeState
}

// save writes upgrade.json after a mark of what was sent.
func (r *upgradeRun) save() {
	st := r.st
	if r.holder != nil {
		st = r.holder
	}
	_ = r.env.State.Write(st)
}

// Upgrade runs `ctrlz upgrade FILE`. It returns the exit code.
func Upgrade(ctx context.Context, cfg UpgradeConfig, env UpgradeEnv) int {
	r := &upgradeRun{env: env, cfg: cfg}
	return r.run(ctx)
}

func (r *upgradeRun) run(ctx context.Context) int {
	env := r.env
	f, err := os.Open(r.cfg.Archive)
	if err != nil {
		env.say("upgrade: the release file is not readable")
		return UpgradeFailed
	}
	defer f.Close()
	sha, err := hashFile(f)
	if err != nil {
		env.say("upgrade: %v", err)
		return UpgradeFailed
	}
	prev, err := env.State.Read()
	if err != nil {
		env.say("upgrade: %v", err)
		return UpgradeFailed
	}
	flushEnd(ctx, env, prev)
	if prev != nil && !prev.Ended && (prev.ArchiveSHA256 != sha || prev.Kind != string(opsrec.KindUpgrade)) {
		// `ctrlz rollback` is a way out only for a run that moved the panel; before that the panel is the release it was, and the way on is
		// the same command (C3-SEC-3).
		switch {
		case prev.Kind == string(opsrec.KindRollback):
			env.say("upgrade: an earlier rollback has not ended; run `ctrlz rollback` again before another command")
		case prev.SwitchedAt != "":
			env.say("upgrade: an earlier upgrade has not ended (release %s to %s); run that command again, or `ctrlz rollback`, before another", prev.From, prev.To)
		default:
			env.say("upgrade: an earlier upgrade has not ended (release %s to %s); run that command again before another", prev.From, prev.To)
		}
		return UpgradeRefused
	}
	cur, err := r.readCurrent()
	if err != nil {
		env.say("upgrade: %v", err)
		return UpgradeFailed
	}
	r.current = cur
	// The same file again after a run that ended has only its notes left to write, or nothing: it is not run twice.
	if prev != nil && prev.Ended && prev.ArchiveSHA256 == sha && prev.Kind == string(opsrec.KindUpgrade) && !prev.NodesOnly && !r.cfg.NodesOnly &&
		(prev.State == "ok" || prev.RolledBack || prev.SwitchedAt != "") {
		r.st = prev
		if pendingNotes(prev) {
			code := r.writeNotes(ctx)
			if code == UpgradeOK {
				// Nothing else is done, and an exit code of 0 alone would read as a run: say so (C3-W22R2-4).
				env.say("upgrade: the audit note of the earlier run (release %s to %s) is written, and nothing else was done", prev.From, prev.To)
				if prev.State != "ok" {
					// The note of a run that failed is written; the exit code is the run's own.
					return prev.failCode()
				}
			}
			return code
		}
		// "In use already" is said from the link and not from the state file alone: after a restore of an older release or a hand switch the
		// file still says ok while an older release runs, and the operator who repeats the upgrade must get it (C3-R3-5).
		if prev.State == "ok" && cur.Name == prev.To {
			env.say("upgrade: release %s is in use already; nothing to do", prev.To)
			return UpgradeOK
		}
	}
	// Another file, or the same file with other flags, starts a new run over upgrade.json: an earlier run that ended and still owes its audit
	// event writes it first, and the new run waits when it cannot (an upgrade needs the admin container anyway) (C3-R4-4).
	if !flushNotes(ctx, env, prev) {
		env.say("upgrade: refused (notes_pending): the audit note of the earlier run (release %s to %s) could not be written; run the command again when the admin container answers", prev.From, prev.To)
		return UpgradeRefused
	}
	resume := prev != nil && !prev.Ended && prev.ArchiveSHA256 == sha
	if resume {
		// A power cut may have come before this command: what the boot may have done is marked before the run is judged or handed on.
		env.noteBoot(prev, cur.Name)
		// A resumed run judges everything from the release it came from and not from the link, which names the new release once the link
		// has moved; and it goes on only while the link is where the run left it (C3-R2-2, C3-SEC-R2-2, C3-SEC-R2-4). The link may name the
		// new release once SwitchedAt is set, and also the old one when the kill came between the two.
		from, err := env.Tree.Read(prev.From)
		if err != nil {
			env.say("upgrade: refused (from_not_kept): the release %s this run came from is not kept on this host; `ctrlz upgrade --abandon` closes that run", prev.From)
			return UpgradeRefused
		}
		if cur.Name != prev.From && !(prev.SwitchedAt != "" && cur.Name == prev.To) {
			env.say("upgrade: refused (link_moved): the run of release %s to %s left the host on release %s, and release %s is in use now; something else changed the link; `ctrlz upgrade --abandon` closes that run", prev.From, prev.To, prev.From, cur.Name)
			return UpgradeRefused
		}
		r.current = from
	}
	if resume && prev.RollingBack != "" {
		// A rollback was under way when the run died: finish it before anything else, from the release it names and not from a new judgement
		// of a link that has moved already (C3-R1-8).
		r.st = prev
		if r.toUnit(ctx) {
			return UpgradeHandedOver
		}
		return r.resumeRollback(ctx, prev)
	}
	if resume && (prev.NodesOnly != r.cfg.NodesOnly || !sameIDs(prev.Skip, r.cfg.Skip) || !sameIDs(prev.NoWitness, r.cfg.NoWitness)) {
		// The flags of a run are part of what it is: a rerun with another set would end a full run as "nodes only" with the stack stopped, or
		// leave a node behind that the first run meant to raise (C3-SEC-5).
		env.say("upgrade: refused (flags_differ): the run of release %s was started %s; run the same command again with the same --nodes-only, --skip-node and --no-witness", prev.To, flagWords(prev))
		return UpgradeRefused
	}
	k, created, err := r.stage(f, sha, cur)
	if errors.Is(err, ErrReleaseInUse) {
		env.say("upgrade: refused (not_newer): this file is release %s, which is in use, and its files are not the ones in use", cur.Name)
		return UpgradeRefused
	}
	if errors.Is(err, ErrReleaseOlderBuild) {
		env.say("upgrade: refused (older_build): this file is an older build of a release that is kept on this host in a newer build; build the release again, or use the newer file")
		return UpgradeRefused
	}
	if errors.Is(err, ErrReleaseNameTaken) {
		env.say("upgrade: refused (name_taken): a release of the name of this file is kept on this host with other files, as a way back from the release in use (%s); build this file under a higher release name", cur.Name)
		return UpgradeRefused
	}
	if err != nil {
		env.say("upgrade: the release file was refused: %v", err)
		return UpgradeRefused
	}
	r.target = k
	if resume {
		r.st = prev
		// The files of this release were just verified, or unpacked again.
		if r.st.Unverified == k.Name {
			r.st.Unverified = ""
		}
		env.say("upgrade: going on with the run of release %s started %s", prev.To, prev.StartedAt)
		// The unit's first try after this command looks like any first try: the tries start again and the boot is the current one. The word
		// of the node step is what tells it that no preflight of its own stands behind a raise, also when the run was cut before that step.
		if r.st.Steps[opsrec.StepNodes] == "" {
			r.st.SetStep(opsrec.StepNodes, opsrec.StepPending)
		}
		// The unit applies the judgement of a step that a cut run left behind; a person who types the command has the step run again.
		r.st.clearVerdict()
		if r.toUnit(ctx) {
			return UpgradeHandedOver
		}
		r.takenUp = true
	} else {
		// A file that the preflight refuses leaves nothing behind in releases/ (C3-SEC-8).
		drop := func() {
			if created {
				env.Tree.Unstage(k)
			}
		}
		if err := r.preflight(ctx, prev); err != nil {
			drop()
			var ref *refusal
			if errors.As(err, &ref) {
				env.say("upgrade: refused (%s): %s", ref.word, ref.detail)
				return UpgradeRefused
			}
			var stop *NodeStop
			if errors.As(err, &stop) {
				env.say("upgrade: refused (%s): node %s", stop.Word, stop.Node)
				env.sayWhy(stop)
				return UpgradeRefused
			}
			env.say("upgrade: the preflight could not run: %v", err)
			return UpgradeFailed
		}
		r.st = &UpgradeState{
			Run: newRunID(), Kind: string(opsrec.KindUpgrade), ArchiveSHA256: sha, From: cur.Name, To: k.Name,
			Manifest: k.Manifest.Version, ManifestFrom: cur.Manifest.Version, Code: k.Info.Code, FromSince: prev.putInUseAt(cur.Name),
			StartedAt: env.Now().UTC().Format(opsrec.TimeLayout), NodesOnly: r.cfg.NodesOnly, Skip: r.cfg.Skip,
			NoWitness: r.cfg.NoWitness, BootID: env.bootID(), RaisedBefore: prev.leftRaised(),
		}
		r.st.SetStep(opsrec.StepPreflight, opsrec.StepOK)
		if env.Unit != nil {
			return r.openInUnit(ctx, drop)
		}
		if err := env.State.Write(r.st); err != nil {
			drop()
			env.say("upgrade: upgrade.json could not be written: %v", err)
			return UpgradeFailed
		}
	}
	r.started = r.st.started()
	r.record(ctx, opsrec.StateRunning)
	return r.steps(ctx)
}

// openInUnit opens a new run for the unit. The unit is started first and waits for the host lock this command holds, so that a command
// killed here leaves either no run at all or one that the unit takes up. A host whose systemd would not take the unit is refused with
// nothing changed (10.11.2).
func (r *upgradeRun) openInUnit(ctx context.Context, drop func()) int {
	env := r.env
	if ctx.Err() != nil {
		drop()
		env.say("upgrade: interrupted before the run was opened; nothing was changed")
		return UpgradeFailed
	}
	// Past this point a Ctrl-C ends only the showing of the run.
	uctx := context.WithoutCancel(ctx)
	if err := env.Unit.Start(uctx, true); err != nil {
		_ = env.Unit.Stop(uctx)
		drop()
		env.say("upgrade: refused (no_unit): the run could not be given to a unit of its own, so nothing was changed: %v", err)
		return UpgradeRefused
	}
	r.st.StartedByUnit, r.st.BootID = true, env.bootID()
	if err := env.State.Write(r.st); err != nil {
		_ = env.Unit.Stop(uctx)
		drop()
		env.say("upgrade: upgrade.json could not be written: %v", err)
		return UpgradeFailed
	}
	return UpgradeHandedOver
}

// toUnit hands a run that is open already to the unit and says true. Its tries start again at zero, as for every run a person asks for.
// It says false when this process goes on with the run: there is no unit, or systemd would not take it, which is said with what that
// costs. An open run is not refused for the want of a unit: it would stay half done.
func (r *upgradeRun) toUnit(ctx context.Context) bool {
	env := r.env
	if env.Unit == nil {
		return false
	}
	uctx := context.WithoutCancel(ctx)
	r.st.Tries = 0
	if err := env.Unit.Start(uctx, false); err != nil {
		// A unit that was enabled and did not start must not come at the next boot beside what this terminal does.
		_ = env.Unit.Stop(uctx)
		r.inTerminal(err)
		return false
	}
	r.st.StartedByUnit, r.st.BootID = true, env.bootID()
	if err := env.State.Write(r.st); err != nil {
		_ = env.Unit.Stop(uctx)
		r.inTerminal(err)
		return false
	}
	return true
}

// inTerminal notes that no unit has the run, and warns.
func (r *upgradeRun) inTerminal(err error) {
	r.st.StartedByUnit = false
	_ = r.env.State.Write(r.st)
	r.env.say("%s: warning: the run goes on in this terminal and not in a unit of its own (%v): keep it open until the run ends; a lost terminal or a reboot leaves the run to be typed again", r.st.Kind, err)
}

// flagWords says how an open run was started, for the line that refuses a rerun with other flags.
func flagWords(st *UpgradeState) string {
	var w []string
	if st.NodesOnly {
		w = append(w, "--nodes-only")
	}
	for _, id := range st.Skip {
		w = append(w, "--skip-node "+id)
	}
	for _, id := range st.NoWitness {
		w = append(w, "--no-witness "+id)
	}
	if len(w) == 0 {
		return "without --nodes-only, --skip-node or --no-witness"
	}
	return "with " + strings.Join(w, " ")
}

// stage unpacks the file under umask 022 (and the unpack sets each mode itself), from the open file the hash was read from.
func (r *upgradeRun) stage(f *os.File, sha string, cur KeptRelease) (KeptRelease, bool, error) {
	defer r.env.umask022()()
	return r.env.Tree.StageFile(f, sha, r.env.Root, r.env.Now().Unix(), cur.Manifest.Version)
}

func (r *upgradeRun) readCurrent() (KeptRelease, error) {
	name, err := r.env.Tree.Current()
	if err != nil || name == "" {
		return KeptRelease{}, errors.New("no release is in use: this host is not installed")
	}
	k, err := r.env.Tree.Read(name)
	if err != nil {
		return KeptRelease{}, errors.New("the release in use cannot be read")
	}
	return k, nil
}

func skipSet(ids []string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// preflight is step 1 (10.9 item 4). Nothing has changed when it refuses. prev is what upgrade.json held before this run, nil for none.
func (r *upgradeRun) preflight(ctx context.Context, prev *UpgradeState) error {
	env, k, cur := r.env, r.target, r.current
	// The order of names and of manifest versions: a bundle that is not above the release in use is no upgrade.
	if c, err := release.CompareVersions(k.Name, cur.Name); err != nil || c <= 0 || k.Manifest.Version <= cur.Manifest.Version {
		return &refusal{"not_newer", "release " + k.Name + " is not above release " + cur.Name}
	}
	// An empty min_from is a release that can be reached from any release (10.2); only a named one is compared (C3-R1-5).
	if c, err := release.CompareVersions(cur.Name, k.Info.MinFrom); k.Info.MinFrom != "" && (err != nil || c < 0) {
		return &refusal{"min_from", "release " + k.Name + " upgrades from release " + k.Info.MinFrom + " and above; " + cur.Name + " is in use: upgrade through an earlier release first"}
	}
	if gib := int64(k.Info.MinFreeGiB); gib > 0 {
		for _, p := range []string{env.Tree.Opt, env.Srv} {
			free, err := env.FreeGiB(p)
			if err != nil {
				return err
			}
			if free < gib {
				return &refusal{"no_space", fmt.Sprintf("%s has %d GiB free, the release wants %d", p, free, gib)}
			}
		}
	}
	if err := r.checkSkips(ctx); err != nil {
		return err
	}
	if err := r.checkNoWitness(ctx); err != nil {
		return err
	}
	admin := distrusting(env.Admin, r.cfg.NoWitness)
	if err := NodePreflight(ctx, admin, skipSet(r.cfg.Skip), env.Clock, env.say); err != nil {
		return err
	}
	if err := r.checkLastStep(ctx, admin, prev); err != nil {
		return err
	}
	if r.cfg.NodesOnly {
		return nil
	}
	if err := r.checkWayBack(); err != nil {
		return err
	}
	if err := env.BackupReady(ctx); err != nil {
		return &refusal{"no_backup", err.Error()}
	}
	// versions.json is written in step 4, after the link moves: a trust directory that is full or read-only would fail there, with the
	// panel half moved. It is asked now, before anything changes (C3-SEC-R3-2).
	if err := probeWritable(env.Tree.Trust); err != nil {
		return &refusal{"trust_not_writable", "the trust directory cannot be written, and versions.json is changed in step 4"}
	}
	missing := false
	for _, d := range k.Info.KeyDomains {
		if _, err := os.Stat(filepath.Join(env.SecretsDir, "kek_"+d)); err != nil {
			missing = true
		}
	}
	if missing {
		if _, err := os.Stat(filepath.Join(env.SecretsDir, "kek_root")); err != nil {
			return &refusal{"no_kek", "a key of the release has no file and kek_root, which derives it, is not here"}
		}
	}
	return nil
}

// checkWayBack tells the operator, before anything moves, that the way back will be closed once the panel has moved: the automatic rollback
// after a failed health check then ends in exit 8 with the panel on the broken release. Two things are known beforehand. The new release's
// min_version (or the highest one this host recorded) may be above the release in use, and then only a newer release helps (C3-W22R3-4,
// 10.9 item 4). Or the files of the release in use may no longer be the ones that were signed, an editor's swap file is enough, which the
// operator can still repair now (10.12.4). Either way the operator confirms, or runs the command with --yes.
func (r *upgradeRun) checkWayBack() error {
	env, k, cur := r.env, r.target, r.current
	if k.Manifest == nil || cur.Manifest == nil {
		return nil
	}
	floor := k.Manifest.MinVersion
	if v, err := trust.ReadVersions(env.Tree.Trust); err == nil && v.MinVersion > floor {
		floor = v.MinVersion
	}
	if floor > cur.Manifest.Version {
		env.say("upgrade: release %s forbids going back to a release below manifest version %d, and release %s (in use) is below it: once the panel moves, `ctrlz rollback` and the automatic rollback after a failed check are closed, and only a newer release helps", k.Name, floor, cur.Name)
		// The way is closed whatever the files hold, so they are not hashed and nobody is asked twice.
		return r.confirmNoWayBack("min_version_not_confirmed")
	}
	// The whole check and not a cheaper one: only the judgement the rollback itself makes says what the rollback will say.
	if err := env.Tree.VerifyKept(cur); err != nil {
		env.say("upgrade: the files of release %s, which is in use, are not the ones that were signed: %v", cur.Name, err)
		// A signature that does not hold is also what every release signed before a change of root key 1 or 2 shows: then no file
		// is wrong and there is nothing to repair, and the release being installed is the way forward.
		if errors.Is(err, errKeptSignature) {
			env.say("upgrade: once the panel moves, `ctrlz rollback` and the automatic rollback after a failed check are closed (not_kept). If you replaced root key 1 or 2 since release %s was signed, this is expected and no file is wrong: answer yes. If you did not, answer no: the manifest.json of that release was changed", cur.Name)
		} else {
			env.say("upgrade: once the panel moves, `ctrlz rollback` and the automatic rollback after a failed check are closed (not_kept). Answer no, repair or remove the file named above, and run the command again")
		}
		return r.confirmNoWayBack("not_kept_not_confirmed")
	}
	return nil
}

// confirmNoWayBack asks whether the run goes on although its way back will be closed; word is the refusal when it does not.
func (r *upgradeRun) confirmNoWayBack(word string) error {
	if r.cfg.Yes {
		return nil
	}
	if r.env.Confirm == nil {
		return &refusal{word, "the way back closes at the switch; run the command with --yes to go on"}
	}
	ok, err := r.env.Confirm("Go on with no way back past this release?")
	if err != nil || !ok {
		return &refusal{word, "the closing of the way back was not confirmed"}
	}
	return nil
}

// probeWritable makes and removes a file in dir.
func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

// checkSkips is step 3 of 10.4 for --skip-node: the ids must name nodes, each skipped node is printed with its last reported version, and
// the operator is asked (unless --yes) because the panel will move ahead of it (C3-R1-7, C3-SEC-4). A node that still serves is refused.
func (r *upgradeRun) checkSkips(ctx context.Context) error {
	env := r.env
	if len(r.cfg.Skip) == 0 {
		return nil
	}
	found, err := CheckSkips(ctx, env.Admin, r.cfg.Skip, r.target.Info.NodeVersion, env.Clock)
	if err != nil {
		return err
	}
	for _, f := range found {
		env.say("%s", DescribeSkip(f))
	}
	if r.cfg.Yes {
		return nil
	}
	if env.Confirm == nil {
		return &refusal{"skip_not_confirmed", "the skipped nodes need an answer; run the command with --yes to give it"}
	}
	ok, err := env.Confirm("Leave the node(s) above out? The panel moves ahead of them and they keep their old bundle until they are upgraded by hand.")
	if err != nil || !ok {
		return &refusal{"skip_not_confirmed", "the skipped nodes were not confirmed"}
	}
	return nil
}

// checkNoWitness judges --no-witness (10.12.1): the ids must name nodes, and the operator is asked (unless --yes), because a node that
// cannot resolve is then not held back on the word of the named ones.
func (r *upgradeRun) checkNoWitness(ctx context.Context) error {
	env := r.env
	if len(r.cfg.NoWitness) == 0 {
		return nil
	}
	all, err := env.Admin.Nodes(ctx)
	if err != nil {
		return err
	}
	for _, id := range r.cfg.NoWitness {
		n, ok := find(all, id)
		if !ok {
			return &refusal{"unknown_node", "--no-witness names " + id + ", which is no node of this panel"}
		}
		env.say("  not a witness: node %s (%s)", n.Name, n.ID)
	}
	if r.cfg.Yes {
		return nil
	}
	if env.Confirm == nil {
		return &refusal{"no_witness_not_confirmed", "leaving a node out as a witness needs an answer; run the command with --yes to give it"}
	}
	ok, err := env.Confirm("Do not take the node(s) above as showing that the outside is reachable? When no other node shows it, a node that cannot resolve is not held back for that.")
	if err != nil || !ok {
		return &refusal{"no_witness_not_confirmed", "leaving the node(s) out as a witness was not confirmed"}
	}
	return nil
}

// checkLastStep asks before a run goes past the node whose step the last run did not see end well, when its row still shows what that step
// would not take (10.12.1). A step is judged only as a node is raised, and a node at the version is not raised again: without this the
// command typed again would move the panel on a node that the new bundle broke. With one node, or under a cut, nothing else would say it.
func (r *upgradeRun) checkLastStep(ctx context.Context, admin NodeAdmin, prev *UpgradeState) error {
	env := r.env
	if prev == nil || prev.InStep == nil {
		return nil
	}
	m := prev.InStep
	all, err := admin.Nodes(ctx)
	if err != nil {
		return err
	}
	n, ok := find(all, m.Node)
	if !ok || n.Status != "active" || skipSet(r.cfg.Skip)[n.ID] || !fresh(n) {
		return nil // gone, left out with its own question, or refused as silent by the preflight
	}
	var bad []string
	switch {
	case m.Resolved && !resolves(n):
		bad = append(bad, "it resolved before that raise and does not now")
	case !m.Mute && mute(n):
		bad = append(bad, "its dns reports nothing, and it did before")
	}
	if n.OpenQuarantine > m.Quarantine {
		bad = append(bad, fmt.Sprintf("it has %d open quarantines, %d before that raise", n.OpenQuarantine, m.Quarantine))
	}
	if n.DNSWithdrawn && !n.DNSHold {
		bad = append(bad, "it is withdrawn from DNS")
	}
	if len(bad) == 0 {
		return nil
	}
	if n.RunningVersion == nil || *n.RunningVersion < m.Version {
		// It did not take the version, or took it and went back: there is no new bundle to roll back, and a run that goes on raises it again.
		runs := "no version"
		if n.RunningVersion != nil {
			runs = fmt.Sprintf("version %d", *n.RunningVersion)
		}
		env.say("upgrade: node %s (%s) was asked to run version %d by an earlier run whose step for it did not end; it reports %s, and %s", n.Name, n.ID, m.Version, runs, strings.Join(bad, "; "))
		env.say("upgrade: a failed try of the new bundle may explain this, and a cut of the international internet explains a node that does not resolve. A run that goes on asks that node again and judges its step by what it shows then. When it is the bundle, answer no and take its target back with `ctrlz-admin node-target %s --clear`", n.ID)
	} else {
		env.say("upgrade: node %s (%s) was raised to version %d by an earlier run whose step for it did not end, and %s", n.Name, n.ID, m.Version, strings.Join(bad, "; "))
		env.say("upgrade: a new bundle that broke the node explains this, and a cut of the international internet explains a node that does not resolve. When it is the bundle, answer no and %s. A run that goes on does not judge that node's step again", takeBack(n.ID))
	}
	if r.cfg.Yes {
		return nil
	}
	if env.Confirm == nil {
		return &refusal{"node_unproven", "going past that node needs an answer; run the command with --yes to give it"}
	}
	yes, err := env.Confirm("Go on past that node?")
	if err != nil || !yes {
		return &refusal{"node_unproven", "going past node " + n.Name + " was not confirmed"}
	}
	return nil
}

// steps runs the steps in order from the first that is not done. The flags of the run are the ones in upgrade.json, which a rerun has
// been checked against, so a resumed run never takes a new --nodes-only or --skip-node from its command line (C3-SEC-5).
func (r *upgradeRun) steps(ctx context.Context) int {
	env := r.env
	type step struct {
		name string
		fn   func(context.Context) error
	}
	list := []step{
		{opsrec.StepBackup, r.stepBackup},
		{opsrec.StepNodes, r.stepNodes},
	}
	if !r.st.NodesOnly {
		list = append(list,
			step{opsrec.StepHost, r.stepHost},
			step{opsrec.StepStack, r.stepStack},
			step{opsrec.StepHealth, r.stepHealth},
			step{opsrec.StepFinish, r.stepFinish},
		)
	}
	// Read before the loop sets any word: what an earlier process of this run did with the backup and the nodes.
	backupEarlier := r.st.StepDone(opsrec.StepBackup)
	nodesEarlier := r.st.StepDone(opsrec.StepNodes)
	// A run that was handed to the unit anew carries no other sign that an earlier process raised nodes already.
	r.takenUp = r.takenUp || r.st.Steps[opsrec.StepNodes] != ""
	for _, s := range list {
		if r.st.StepDone(s.name) {
			continue
		}
		if ctx.Err() != nil {
			return r.interrupted(s.name)
		}
		// Before the look at the nodes, which is to be the last thing before the panel moves. Once the link has moved there is nothing to
		// renew: the database may be the new release's already.
		if s.name == opsrec.StepHost && backupEarlier && r.st.SwitchedAt == "" && r.backupStale() {
			if err := r.renewBackup(ctx); err != nil {
				return r.failed(ctx, opsrec.StepBackup, err)
			}
		}
		if s.name == opsrec.StepHost && nodesEarlier {
			r.lookAtNodes(ctx)
		}
		r.st.SetStep(s.name, opsrec.StepRunning)
		r.st.StepAt = env.Now().UTC().Format(opsrec.TimeLayout)
		_ = env.State.Write(r.st)
		env.say("step %s", s.name)
		if err := s.fn(ctx); err != nil {
			return r.failed(ctx, s.name, err)
		}
		r.st.SetStep(s.name, opsrec.StepOK)
		if err := env.State.Write(r.st); err != nil {
			env.say("upgrade: upgrade.json could not be written: %v", err)
			return UpgradeFailed
		}
		r.record(ctx, opsrec.StateRunning)
	}
	// A run is closed as ok only when every step of its list says ok: a state file that was edited, or a step list that changed between
	// two tools, must not end a run that skipped a step.
	for _, s := range list {
		if !r.st.StepDone(s.name) {
			return r.failed(ctx, s.name, &stepError{word: "failed", err: errors.New("the step is not done")})
		}
	}
	if r.st.NodesOnly {
		return r.end(ctx, "ok", UpgradeOK, "nodes only: the release is staged; run the command again without --nodes-only to move the panel")
	}
	// Every step is done, and a context that ended after the last of them would make the schema read, the judgement, the record and the
	// notes fail on it, and end the run as ok with nothing of them. The run stays open instead, every step ok, and the same command ends it
	// (C3-W22R3-3).
	if ctx.Err() != nil {
		return r.interrupted("end")
	}
	return r.writeNotesAndEnd(ctx)
}

// stepBackup runs the three runs of B6 in this process, each verified: the way back past a bad upgrade is a restore, so the base it would
// use is made now. A node-only run needs none: the panel does not change.
func (r *upgradeRun) stepBackup(ctx context.Context) error {
	if r.st.NodesOnly {
		return nil
	}
	at := r.env.Now()
	if err := r.makeBackup(ctx); err != nil {
		return err
	}
	r.st.BackupAt = at.UTC().Format(opsrec.TimeLayout)
	return nil
}

func (r *upgradeRun) makeBackup(ctx context.Context) error {
	for _, k := range []opsrec.Kind{opsrec.KindBase, opsrec.KindClickHouse, opsrec.KindSecrets} {
		if err := r.env.Backup(ctx, k); err != nil {
			return &stepError{word: "no_backup", err: err}
		}
	}
	return nil
}

// backupStale says the run's backup is too old, or of a time that can not be told, to stand for the way back of a panel that moves now. A
// time ahead of the clock is one the clock can not vouch for.
func (r *upgradeRun) backupStale() bool {
	at, err := time.Parse(opsrec.TimeLayout, r.st.BackupAt)
	if err != nil {
		return true
	}
	age := r.env.Now().Sub(at)
	return age < 0 || age > backupFreshFor
}

// renewBackup asks of a run that is taken up what was asked of it when it opened, for a run can wait days between its backup and the move
// of the panel (T407-upgrade-S2): the three runs are made again, and the repository has to show that the WAL is archived again, which is
// what reaches from the base to the second before the switch. BackupReady alone would not do: it says nothing of a disk that takes no new
// base, and right after a boot it lags, so it is waited for and not asked once.
//
// The step stays ok and BackupAt stays old until all of it has passed, so a process that is cut in here does the whole of it again.
func (r *upgradeRun) renewBackup(ctx context.Context) error {
	env := r.env
	env.say("upgrade: the backup of this run is more than %s old; it is made again before the panel moves", backupFreshFor)
	r.st.StepAt = env.Now().UTC().Format(opsrec.TimeLayout)
	_ = env.State.Write(r.st)
	r.waitForAdmin(ctx)
	at := env.Now()
	if err := r.makeBackup(ctx); err != nil {
		return err
	}
	err := env.BackupReady(ctx)
	for until := env.Clock.Now().Add(backupReadyWait); err != nil && ctx.Err() == nil && env.Clock.Now().Before(until); {
		env.Clock.Sleep(nodeReadEvery)
		err = env.BackupReady(ctx)
	}
	if err != nil {
		return &stepError{word: "no_backup", err: err}
	}
	r.st.BackupAt = at.UTC().Format(opsrec.TimeLayout)
	if err := env.State.Write(r.st); err != nil {
		return &stepError{word: "failed", err: errors.New("upgrade.json could not be written")}
	}
	return nil
}

// stepNodes puts the release's node bundle in place and raises each node to its version. The bundle must be at the release's node
// version and staged or active before any raise: a node asked for a version the hub cannot serve fails or waits out ten minutes with a
// target left in place (C3-R1-3, C2 seam b).
func (r *upgradeRun) stepNodes(ctx context.Context) error {
	env, k := r.env, r.target
	if k.Info.NodeVersion != 0 {
		code := env.Bundles.Run(ctx, filepath.Join(k.Dir, "bundles"), "node")
		all, err := env.Admin.Nodes(ctx)
		if err != nil {
			return err
		}
		// The bundle at exactly node_version is needed only when a node is below it. A hotfix of an older line carries the bundle its
		// nodes already run or pass; that bundle is "previous" by now, and demanding it staged or active would refuse the hotfix (C3-R4-6).
		if code != InstallOK || (nodesBelow(all, skipSet(r.st.Skip), k.Info.NodeVersion) && !env.Bundles.nodeBundleHeld(ctx, int64(k.Info.NodeVersion))) {
			return &stepError{word: "no_node_bundle", err: fmt.Errorf("the panel holds no staged or active node bundle at version %d", k.Info.NodeVersion)}
		}
		admin := &markingAdmin{
			NodeAdmin: distrusting(env.Admin, r.st.NoWitness), trustDir: env.Tree.Trust, st: r.st, version: k.Info.NodeVersion,
			save: func() error { return env.State.Write(r.st) }, resumed: r.takenUp,
		}
		if err := NodePhase(ctx, admin, k.Info.NodeVersion, skipSet(r.st.Skip), env.Clock, env.say); err != nil {
			// Whatever ended the phase, a mark no node answered ok to goes back: a run that stops with no node asked has changed no node
			// (C3-SEC-W22R2-2). Undo keeps it when an ask got no answer.
			admin.Undo()
			var stop *NodeStop
			if errors.As(err, &stop) {
				r.st.StoppedNode = stop.Node
				return &stepError{word: stop.Word, err: stop, node: true}
			}
			return err
		}
		// A run of the nodes alone ends here and never reaches step 6, so its closing word is said now. A read that fails leaves it
		// unsaid: the nodes have passed their steps.
		if r.st.NodesOnly && r.st.raisedANode() {
			if all, err := admin.Nodes(ctx); err == nil {
				sayUnchecked(activeNodes(all, skipSet(r.st.Skip)), all, env.say)
			}
		}
	}
	return nil
}

// stepHost is step 4: the images, the host tool and units of the new release, the secrets it names, the link and versions.json. The link
// moves after everything that can fail without hurting the release in use, and only then does SwitchedAt start the 14 days of a way back.
func (r *upgradeRun) stepHost(ctx context.Context) error {
	env, k := r.env, r.target
	defer env.umask022()()
	if err := loadImageDir(ctx, env.Compose, filepath.Join(k.Dir, "images"), true); err != nil {
		return &stepError{word: "image_refused", err: err}
	}
	apply := env.ApplyHost
	if apply == nil {
		apply = ApplyHost
	}
	starters := env.enabledStarters(ctx)
	if err := apply(ctx, ApplyHostInput{HostDir: filepath.Join(k.Dir, "host"), Paths: env.Paths, Run: env.Run, Panel: true}); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	env.startInactive(ctx, starters)
	// The new release's own script, not Compose.Do: that one runs /opt/ctrlz/current, which is still the old release here, and its
	// gen-secrets knows only the secret names of the old release. A release that adds a secret file would then start with the file missing
	// and be rolled back (C3-R2-1). The link has not moved, so the script is named by path; it reads the files of its own release.
	if _, err := env.Run.Run(ctx, "sh", filepath.Join(k.Dir, "scripts", "host-compose.sh"), "gen-secrets", k.Name); err != nil {
		return &stepError{word: "host_failed", err: errors.New("gen-secrets failed")}
	}
	// The pin is read while the old hub still runs: after a reboot past this point ctrlz-panel.service starts the new release (10.11.4).
	r.readOldHubPin(ctx)
	if r.st.SwitchedAt == "" {
		r.st.SwitchedAt = env.Now().UTC().Format(opsrec.TimeLayout)
		_ = env.State.Write(r.st)
	}
	if err := env.Tree.Switch(k.Name); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	if err := trust.UpdateVersions(env.Tree.Trust, func(v *trust.Versions) { raiseVersions(v, k) }); err != nil {
		return &stepError{word: "host_failed", err: err}
	}
	return nil
}

// raiseVersions is what putting release k in use writes to versions.json: the panel name, and the node version and the highest min_version
// ever signed, which only rise. The mark is what a later rollback or restore judges against, so that a second step back is not judged
// against an older release's lower floor (C3-SEC-R3-3).
func raiseVersions(v *trust.Versions, k KeptRelease) {
	v.Panel = k.Name
	if k.Info.NodeVersion > v.Node {
		v.Node = k.Info.NodeVersion
	}
	if k.Manifest != nil && k.Manifest.MinVersion > v.MinVersion {
		v.MinVersion = k.Manifest.MinVersion
	}
}

// stepStack is step 5: stop the apps, recreate the data services, repair the bootstrap, migrate, bring the rest up. The moment the migrate
// verb ends with 0 is written to upgrade.json: from then on the new release's migrations are in the database, and a rollback runs that
// release's migrate once more (CheckReach) before it goes back; before it, that migrate is the failing step itself.
func (r *upgradeRun) stepStack(ctx context.Context) error {
	r.readOldHubPin(ctx)
	// Set when this attempt wrote AnalyticsStarted. A mark of an earlier attempt of the same run stays: that attempt may have reached
	// ClickHouse, whatever this one does.
	markedAnalytics := false
	return bringUpStack(ctx, r.env.Script, r.target, true, func(verb string) error {
		// The marker is on disk before the first verb that can change the database or its roles. A write that fails stops the run here,
		// before anything is changed, and not after, where the rollback would not know (C3-SEC-R3-1).
		changed := false
		if verb == "stop-apps" && !r.st.StackDown {
			r.st.StackDown, changed = true, true
		}
		if (verb == "bootstrap-repair" || verb == "migrate") && !r.st.MigrateStarted {
			r.st.MigrateStarted, changed = true, true
		}
		if verb == "migrate" && !r.st.AnalyticsStarted {
			r.st.AnalyticsStarted, markedAnalytics, changed = true, true, true
		}
		if changed {
			if err := r.env.State.Write(r.st); err != nil {
				return errors.New("upgrade.json could not be written")
			}
		}
		return nil
	}, func(verb string, err error) {
		switch {
		case verb == "apps" && err == nil:
			r.st.StackDown = false
		case verb != "migrate":
			return
		case err == nil:
			r.st.Migrated = true
		case markedAnalytics && ExitCode(err) == upgradescript.ExitBeforeAnalytics:
			r.st.AnalyticsStarted = false
		default:
			return
		}
		_ = r.env.State.Write(r.st)
	})
}

// readOldHubPin keeps the pin of the hub that is still running, once, before the apps are stopped. A pin that cannot be read (the old hub is
// down already) leaves step 6 with the file the new hub wrote and nothing more, and the run says so.
func (r *upgradeRun) readOldHubPin(ctx context.Context) {
	env := r.env
	// Once the repair or a migrate was started, or a boot may have started the new release, what answers may be the new hub, and its pin
	// taken for the old one would pass step 6 with anything.
	if r.st.HubPin != "" || env.HubPin == nil || r.st.MigrateStarted || r.pinTried {
		return
	}
	r.pinTried = true
	pin, err := env.hubPinOf(ctx, r.current.Dir)
	if err != nil || len(pin) == 0 {
		env.say("upgrade: the pin of the running hub could not be read; step 6 will compare the new hub with its own file only")
		return
	}
	r.st.HubPin = hex.EncodeToString(pin)
	_ = env.State.Write(r.st)
}

// bringUpStack is step 5 for a release k: used by an upgrade (with the migration of k) and by a rollback (with k the older release, whose
// migrate answers by the schema alone). before, when not nil, is asked before each verb and stops the run with its error; done, when not
// nil, is told how each verb ended.
func bringUpStack(ctx context.Context, s UpgradeScripter, k KeptRelease, repair bool, before func(verb string) error, done func(verb string, err error)) error {
	verbs := []string{"stop-apps", "data"}
	if repair && k.Info.Bootstrap {
		verbs = append(verbs, "bootstrap-repair")
	}
	verbs = append(verbs, "migrate", "apps")
	for _, v := range verbs {
		if before != nil {
			if err := before(v); err != nil {
				return &stepError{word: "stack_failed", err: err}
			}
		}
		err := s.Do(ctx, v, k.Dir)
		if done != nil {
			done(v, err)
		}
		if err != nil {
			return &stepError{word: "stack_failed", err: fmt.Errorf("%s failed (%d)", v, ExitCode(err))}
		}
	}
	return nil
}

// stepHealth is step 6.
func (r *upgradeRun) stepHealth(ctx context.Context) error {
	if err := checkServicesOf(ctx, r.env, r.target); err != nil {
		return &stepError{word: "unhealthy", err: err}
	}
	// The leaf equals the file the new hub wrote; the file must also equal the pin the nodes hold (C3-SEC-R3-4).
	if r.st.HubPin != "" && r.env.HubPin != nil {
		got, err := r.env.hubPinOf(ctx, r.target.Dir)
		if err != nil || hex.EncodeToString(got) != r.st.HubPin {
			return &stepError{word: "unhealthy", err: errors.New("the hub's pin is not the one the nodes hold")}
		}
	}
	r.reportNodes(ctx)
	r.reportAlerts(ctx)
	return nil
}

// alertKindRE is what an alert kind looks like (a closed word of the workers' tables); anything else is printed as "?", so a row of the
// database can never put text of its own on the operator's terminal.
var alertKindRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// reportAlerts prints the critical alerts opened since the run started and still open (10.4 step 6: "New critical alerts ... are printed
// and decide nothing"). A tenant, a node or a network can raise one while the panel restarts, so it never fails the run: the operator reads
// the list and may run `ctrlz rollback`. Only the kind and a count are printed, never the params, which name tenants and nodes.
func (r *upgradeRun) reportAlerts(ctx context.Context) {
	env := r.env
	if env.PSQL == nil {
		return
	}
	// The bound is the start of the run, formatted by this tool; parsing it first keeps anything else out of the statement.
	started, err := time.Parse(opsrec.TimeLayout, r.st.StartedAt)
	if err != nil {
		return
	}
	out, err := env.PSQL(ctx, "SELECT kind, count(*) FROM ctrlz.alerts WHERE severity = 'critical' AND resolved_at IS NULL AND created_at >= '"+
		started.UTC().Format(opsrec.TimeLayout)+"' GROUP BY kind ORDER BY kind;\n")
	if err != nil {
		env.say("upgrade: the new critical alerts could not be read")
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		kind, n, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		if !alertKindRE.MatchString(kind) {
			kind = "?"
		}
		if c, err := strconv.Atoi(n); err != nil || c < 1 {
			n = "?"
		}
		env.say("upgrade: a critical alert opened since the start of this run: %s (%s); look at it before you leave, and `ctrlz rollback` is still open", kind, n)
	}
}

// nodesBackWait bounds how long step 6 waits for the nodes to be heard again after the panel restarted (10.12.6).
const nodesBackWait = 2 * time.Minute

// reportNodes prints the nodes that are not back on the hub after the panel restarted (10.4 step 6). A node is heard again only with its
// next heartbeat, and until then its row is the one from before the restart, which may be seconds old: a node counts as back only with a
// heartbeat written after this wait began. It reads until each node has one, for a bounded time. It decides nothing: the run is as good as
// it was, and the operator who sees a node still silent can run `ctrlz rollback`. The new critical alerts that step 6 also names are
// printed by reportAlerts.
func (r *upgradeRun) reportNodes(ctx context.Context) {
	env := r.env
	skip := skipSet(r.st.Skip)
	var all []NodeInfo
	var err error
	admin := distrusting(env.Admin, r.st.NoWitness)
	start := env.Clock.Now()
	var silent func(NodeInfo) bool
	for deadline := start.Add(nodesBackWait); ; {
		all, err = admin.Nodes(ctx)
		since := env.Clock.Now().Sub(start)
		// The age is in whole seconds, so a row of age a was written less than a+1 seconds ago.
		silent = func(n NodeInfo) bool { return !fresh(n) || time.Duration(*n.HeartbeatAgeS+1)*time.Second > since }
		if err == nil && !slices.ContainsFunc(activeNodes(all, skip), silent) {
			break
		}
		if ctx.Err() != nil || !env.Clock.Now().Before(deadline) {
			break
		}
		env.Clock.Sleep(nodeReadEvery)
		// A run that was interrupted during the wait says nothing of nodes it did not finish looking at.
		if ctx.Err() != nil {
			return
		}
	}
	if err != nil {
		env.say("upgrade: the nodes could not be read to see whether they are back on the hub")
		return
	}
	_, there := witness(all)
	var back []NodeInfo
	for _, n := range activeNodes(all, skip) {
		if silent(n) {
			env.say("upgrade: node %s (%s) is not back on the hub yet; look at it before you leave, and `ctrlz rollback` is still open", n.Name, n.ID)
			continue
		}
		back = append(back, n)
		if other, alone := isolatedAlone(n, all); alone {
			// Under a cut every node is isolated and no one of them is called so; one that is so alone has a fault of its own.
			env.say("upgrade: node %s (%s) is back and cannot resolve while node %s does; look at it before you leave, and `ctrlz rollback` is still open", n.Name, n.ID, other.Name)
		} else if there && mute(n) {
			env.say("upgrade: node %s (%s) is back and reports no working resolve path (its dns may be down); look at it before you leave, and `ctrlz rollback` is still open", n.Name, n.ID)
		}
	}
	// With no node raised, by this run or a failed one before it, there is nothing unchecked to name and nothing to take back.
	if r.st.raisedANode() {
		sayUnchecked(back, all, env.say)
	}
}

func checkServicesOf(ctx context.Context, env UpgradeEnv, k KeptRelease) error {
	return env.CheckStack(ctx, k.Dir)
}

// CheckStack is the end test of 10.4 step 6 (CheckServices with this run's seams filled in) for the release whose directory is dir. The
// restore calls it at step 10 (p7-admin-ops 9.6), so the restored stack is judged by the one test the upgrade and the rollback use and not by
// a second copy of it.
func (env UpgradeEnv) CheckStack(ctx context.Context, dir string) error {
	h := env.Health
	h.Ready = func(ctx context.Context) error { return env.Script.Do(ctx, "ready", dir) }
	h.Compose = env.Compose
	if env.HubPin != nil {
		h.HubPin = func(pctx context.Context) ([]byte, error) { return env.HubPin(pctx, dir) }
	}
	return CheckServices(ctx, h)
}

// stepFinish is step 7 on success: the other bundles of the release go to the worker, old releases and their images go, and the schema
// numbers are read for the record.
func (r *upgradeRun) stepFinish(ctx context.Context) error {
	env, k := r.env, r.target
	// The node bundle was taken in step 3; a bundle that is refused or held is told and never fails the upgrade.
	env.Bundles.Run(ctx, filepath.Join(k.Dir, "bundles"))
	// Ctrl-C or SIGTERM during the import cuts it, and its result is told and ignored: without this check the step would end ok on a dead
	// context with the bundles never taken, and the same file again would say "in use already". Returning the error leaves the run open at
	// this step, and the same command does it again (C3-W22R3-3).
	if err := ctx.Err(); err != nil {
		return err
	}
	removed, err := env.Tree.pruneWithImages(3, r.st.From)
	if err != nil {
		env.say("upgrade: old releases were not all removed: %v", err)
	}
	if len(removed.Images) > 0 {
		if err := env.Script.Do(ctx, "image-rm", k.Dir, removed.Images...); err != nil {
			env.say("upgrade: old images were not all removed")
		}
	}
	return ctx.Err()
}

// stepError carries the closed word a failure is recorded with.
type stepError struct {
	word string
	err  error
	node bool
}

func (e *stepError) Error() string { return e.word + ": " + e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

// failed ends the run after a step failed. A failure at a node, or before the link moved, leaves the panel as it was; after the link moved
// the run goes back by itself.
func (r *upgradeRun) failed(ctx context.Context, step string, err error) int {
	env := r.env
	// A cancelled context is Ctrl-C or SIGTERM, not a failure of the step: the run is left open, with the step as it was, and the same
	// command goes on from it. Judging it a failure would roll a half-done upgrade back on a dead context, or close the run and leave the
	// stack stopped under a state that refuses the same file as "not newer" (C3-R1-6).
	if ctx.Err() != nil {
		return r.interrupted(step)
	}
	r.st.SetStep(step, opsrec.StepFailed)
	word := "failed"
	var se *stepError
	if errors.As(err, &se) {
		word = se.word
	}
	r.st.Error = word
	// The tries of the way back are counted from the try that judged the step (10.11.4).
	if r.st.Tries > 1 {
		r.st.Tries = 1
	}
	// Written before anything else, so a kill before the rollback starts leaves the judgement: the unit applies it, and a command that is
	// typed again runs the step again.
	_ = env.State.Write(r.st)
	var stop *NodeStop
	if errors.As(err, &stop) {
		env.say("upgrade: %s", DescribeNodeStop(stop))
		env.sayWhy(stop)
		return r.conclude(ctx, step, true)
	}
	env.say("upgrade: step %s failed (%s): %v", step, word, err)
	return r.conclude(ctx, step, false)
}

// conclude ends a run after a step was judged failed: at once while the panel has not moved, else with the automatic rollback.
func (r *upgradeRun) conclude(ctx context.Context, step string, atNode bool) int {
	switch {
	case atNode:
		return r.end(ctx, "failed", UpgradeStoppedAtNode, "")
	case r.st.SwitchedAt == "" || step == opsrec.StepBackup || step == opsrec.StepNodes:
		return r.end(ctx, "failed", UpgradeFailed, "nothing changed on the panel")
	}
	// The link has moved: the previous release comes back by itself (item 5, automatic).
	r.env.say("upgrade: putting release %s back in use", r.st.From)
	return r.automaticRollback(ctx)
}

// interrupted leaves the run open after Ctrl-C or SIGTERM. Nothing is rolled back and nothing is closed; the state file says where it was.
func (r *upgradeRun) interrupted(step string) int {
	_ = r.env.State.Write(r.st)
	if r.job {
		// A stop of the unit, or the shutdown of the server.
		r.env.say("upgrade: interrupted during step %s; the run goes on at the next boot, or when the same command is run again", step)
		return UpgradeFailed
	}
	r.env.say("upgrade: interrupted during step %s; run the same command again to go on", step)
	return UpgradeFailed
}

// end closes the run: the state file, the record and the line the operator reads.
func (r *upgradeRun) end(ctx context.Context, state string, code int, line string) int {
	if state != "ok" {
		// Before the end is written and recorded: a try killed in it reaches this end again, and the record needs the admin container.
		r.upOnce(ctx)
	}
	r.st.Ended, r.st.State, r.st.Exit = true, state, code
	if state == "ok" {
		r.st.Error = ""
	}
	_ = r.env.State.Write(r.st)
	st := opsrec.StateOK
	if state != "ok" {
		st = opsrec.StateFailed
	}
	r.recordEnd(ctx, st)
	if line != "" {
		r.env.say("upgrade: %s", line)
	}
	return code
}

// upOnce brings the panel up on the release the link names when the unit ends a run with the apps stopped (10.11.4). It is what the next
// boot does anyway; no service starts on a schema it can not read; and with the panel up the users can change their rules, the nodes get
// their configuration, and the record and the alert of this run reach the admin. A command in a terminal leaves the stack as it is.
func (r *upgradeRun) upOnce(ctx context.Context) {
	if !r.job || !r.st.StackDown || ctx.Err() != nil {
		return
	}
	// The unit starts no files as root that it can not match with their manifest, whatever brought the run here (10.11.4). The next boot
	// does start them, so the line says so.
	cur, _ := r.env.Tree.Current()
	if k, err := r.env.Tree.Read(cur); err != nil || r.env.Tree.VerifyKept(k) != nil {
		r.env.say("%s: the files of release %s, which is in use, do not match its manifest, so the panel is not started; a restart of the server would start them: repair or restore before one", r.st.Kind, cur)
		return
	}
	r.env.say("%s: bringing the panel up on the release that is in use, so that it serves while a person looks", r.st.Kind)
	if _, err := r.env.Compose.Do(ctx, "up", "300"); err != nil {
		r.env.say("%s: the panel could not be brought up; DNS on the nodes goes on with the configuration they hold", r.st.Kind)
		return
	}
	r.st.StackDown = false
}

// detail is the record of the run as it stands.
func (r *upgradeRun) detail() opsrec.UpgradeDetail {
	st := r.st
	d := opsrec.UpgradeDetail{
		Class: "panel", From: st.From, To: st.To, ManifestVersion: int64(st.Manifest), Code: st.Code, Schema: st.Schema, MinCode: r.minCode,
		Steps: map[string]string{}, StoppedNode: st.StoppedNode, Error: st.Error, Rollback: st.Rollback, RollbackTo: st.RollbackTo, RestoreUntil: st.RestoreUntil, RolledBack: st.RolledBack, NodesOnly: st.NodesOnly,
	}
	// A nodes-only run leaves the panel on the release it was on, and the worker folds manifest_version into active_version of the panel class.
	if st.NodesOnly {
		d.ManifestVersion = int64(st.ManifestFrom)
		d.Code = 0
	}
	for _, s := range opsrec.UpgradeSteps() {
		w := st.Steps[s]
		if w == "" {
			w = opsrec.StepPending
		}
		d.Steps[s] = w
	}
	d.Releases = r.releaseNames()
	return d
}

func (r *upgradeRun) releaseNames() []string {
	kept, err := r.env.Tree.Kept()
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range kept {
		out = append(out, k.Name)
	}
	return out
}

// record sends the row of the run; a record that cannot be sent is kept by the recorder and never ends the run. It says whether the row
// was sent and answered.
func (r *upgradeRun) record(ctx context.Context, state opsrec.State) bool {
	kind := opsrec.KindUpgrade
	if r.st.Kind == string(opsrec.KindRollback) {
		kind = opsrec.KindRollback
	}
	if err := recordUpgradeRun(ctx, r.env.Rec, r.st.Run, kind, state, r.started, r.env.Now(), r.detail()); err != nil {
		r.env.say("upgrade: the record of this run was not sent: %v", err)
		return false
	}
	return true
}

// recordEnd sends the row of a run that ended (its Ended is on disk already) and remembers that it went, so that a kill between the state
// write and the send is made good by the next command (flushEnd), instead of leaving the row at running for ever (C3-W22R2-3).
func (r *upgradeRun) recordEnd(ctx context.Context, state opsrec.State) {
	if r.record(ctx, state) && r.env.Rec != nil {
		r.st.EndSent = true
		r.save()
	}
}

// flushEnd sends again the row of an earlier run that ended and whose row is not known to have gone, before a new command replaces its
// upgrade.json. The row's id is the run's, and the table takes a row only while it says running, so a row that did go the first time is
// left as it is.
func flushEnd(ctx context.Context, env UpgradeEnv, st *UpgradeState) {
	if st == nil || !st.Ended || st.EndSent || env.Rec == nil {
		return
	}
	r := &upgradeRun{env: env, st: st, started: st.started()}
	if st.State == "ok" && !st.NodesOnly && env.PSQL != nil {
		r.readSchema(ctx)
	}
	state := opsrec.StateOK
	if st.State != "ok" {
		state = opsrec.StateFailed
	}
	r.recordEnd(ctx, state)
}

// writeNotesAndEnd closes a good run: the schema numbers are read, the audit note written, then the run ends. A note that cannot be written
// leaves the run ended with UpgradeNotesPending, and the next run of the command writes it.
func (r *upgradeRun) writeNotesAndEnd(ctx context.Context) int {
	r.readSchema(ctx)
	r.judgeRollback(ctx)
	r.st.Ended, r.st.State = true, "ok"
	r.st.Error = ""
	_ = r.env.State.Write(r.st)
	r.recordEnd(ctx, opsrec.StateOK)
	r.env.say("upgrade: release %s is in use", r.st.To)
	return r.writeNotes(ctx)
}

// readSchema reads the migration number and the floor after the migration, for the record. A failure leaves them zero.
func (r *upgradeRun) readSchema(ctx context.Context) {
	out, err := r.env.PSQL(ctx, "SELECT (SELECT min_code FROM ctrlz.schema_compat), (SELECT max(version_id) FROM ctrlz.schema_migrations);\n")
	if err != nil {
		return
	}
	a, b, ok := strings.Cut(strings.TrimSpace(out), "|")
	if !ok {
		return
	}
	if v, err := strconv.ParseInt(a, 10, 64); err == nil {
		r.minCode = v
	}
	if v, err := strconv.ParseInt(b, 10, 64); err == nil {
		r.st.Schema = v
	}
}

type noteEvent struct {
	name   string
	fields map[string]string
}

// expectedNotes are the audit events a run owes (10.9 item 9): an upgrade that moved the panel writes release.upgraded, one that came back
// also release.rolled_back (automatic), and a rollback command writes release.rolled_back alone.
func expectedNotes(st *UpgradeState) []noteEvent {
	var out []noteEvent
	// Whatever the end, a run that moved the link changed the release in use: the row says the outcome through the run record (C3-R3-7).
	if st.Kind == string(opsrec.KindUpgrade) && (st.State == "ok" || st.RolledBack || st.SwitchedAt != "") && !st.NodesOnly {
		out = append(out, noteEvent{EventReleaseUpgraded, map[string]string{"from": st.From, "to": st.To}})
	}
	if st.RolledBack {
		out = append(out, noteEvent{EventReleaseRolledBack, map[string]string{"from": st.To, "to": st.From, "automatic": "true"}})
	}
	if st.Kind == string(opsrec.KindRollback) && st.State == "ok" {
		out = append(out, noteEvent{EventReleaseRolledBack, map[string]string{"from": st.From, "to": st.To, "automatic": "false"}})
	}
	return out
}

// writeNotes writes the audit events of the run that are not written yet. One that cannot be written is told, kept in upgrade.json as not
// written, and left for the next run of the same command.
func (r *upgradeRun) writeNotes(ctx context.Context) int {
	st := r.st
	// What is owed of the upgrade that a typed rollback closed goes first, as it happened first.
	pending := !r.sendClosed(ctx)
	for _, e := range expectedNotes(st) {
		if st.NoteWritten(e.name) {
			continue
		}
		if r.env.Rec == nil {
			continue
		}
		if err := r.env.Rec.NoteErr(ctx, e.name, e.fields); err != nil {
			r.env.say("upgrade: the audit note %s was not written: %v", e.name, err)
			pending = true
			continue
		}
		st.Notes = append(st.Notes, e.name)
		r.save()
	}
	if pending {
		return UpgradeNotesPending
	}
	return UpgradeOK
}
