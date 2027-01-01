package hostops

// `ctrlz adopt prepare FILE` (p7-panel-convert 5): everything the conversion needs that can be done while the hand-made panel serves
// users. It runs the checks of `check`, unpacks and verifies the release, loads its images, tags the images that run now, derives the
// new firewall.conf, rehearses the migration on a copy of the database, puts the copy of the tool and the units of the run in place,
// tries the way back dry and writes prepared.json, which `start` asks for.
//
// It stops and restarts no service, and the files it leaves lie below /opt/ctrlz/releases, in the work directory of adopt and among
// the units of systemd, where the three units of the run are written and neither enabled nor started. A release
// that was refused does not stay under releases/, and no other one stays beside FILE's: a later `ctrlz rollback` would take it for the
// release that ran before. Every step
// may be run again after a kill at any point: the unpack starts over, an image that is loaded is left, a tag and a file are replaced,
// and a scratch left behind is removed first. prepared.json is taken away before the first change and written last, so a run that did
// not finish never leaves the proof of an earlier one standing.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The words of the refusals that only `prepare` has; those of `check` are its own too.
const (
	AdoptScratchLeft     = "scratch_left"
	AdoptScratchUnarmed  = "scratch_timer"
	AdoptReleaseTaken    = "release_taken"
	AdoptUnpackFailed    = "unpack_failed"
	AdoptImagesFailed    = "images_failed"
	AdoptRehearsalFailed = "rehearsal_failed"
	AdoptRehearsalSlow   = "rehearsal_slow"
	AdoptCounts          = "counts_change"
	AdoptSchemaDrift     = "schema_drift"
	AdoptDriftUnaccepted = "drift_unaccepted"
	AdoptWriteFailed     = "write_failed"
	AdoptDryRunFailed    = "dry_run_failed"
)

const (
	// adoptPreparedFile is the proof `start` asks for (5.1 step 7), in the work directory.
	adoptPreparedFile = "prepared.json"
	// adoptNewDir holds what prepare derived for the new layout, for a person to read before the night.
	adoptNewDir = "new"
	// adoptPreparedAge is how old a rehearsal `start` still takes: it must be of the same night (5.2).
	adoptPreparedAge = 6 * time.Hour
	// adoptToolCap bounds the read of the release's host tool, a static Go program.
	adoptToolCap = 256 << 20
)

// ErrAdoptNotPrepared is a `start` with no rehearsal that still counts.
var ErrAdoptNotPrepared = errors.New("hostops: not_prepared: there is no rehearsal of this night")

// AdoptPrepared is prepared.json. It holds names, hashes, times and rights of database roles: no secret and no row.
type AdoptPrepared struct {
	Release       string `json:"release"`
	ArchiveSHA256 string `json:"archive_sha256"`
	RehearsedAt   string `json:"rehearsed_at"`
	// MigrateSeconds is how long `bootstrap-repair` and `migrate` took on the copy: the window repeats them.
	MigrateSeconds int    `json:"migrate_seconds"`
	SchemaSHA256   string `json:"schema_sha256"`
	// DriftSHA256 is the accepted drift and Drift its list, both empty when the live database lacks no right.
	DriftSHA256 string   `json:"drift_sha256"`
	Drift       []string `json:"drift"`
}

// ReadAdoptPrepared reads prepared.json from the work directory and refuses one that does not read, is not whole, or is too old.
// Anything else it refuses is ErrAdoptNotPrepared too: `start` has one answer to all of them.
func ReadAdoptPrepared(work string, now time.Time) (AdoptPrepared, error) {
	var p AdoptPrepared
	b, err := readCapped(filepath.Join(work, adoptPreparedFile), 1<<20)
	if err != nil || json.Unmarshal(b, &p) != nil {
		return AdoptPrepared{}, ErrAdoptNotPrepared
	}
	at, err := time.Parse(time.RFC3339, p.RehearsedAt)
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	// A time far ahead of the clock is one of a clock that moved: it says nothing about the age.
	if err != nil || p.Release == "" || !hash.MatchString(p.ArchiveSHA256) || !hash.MatchString(p.SchemaSHA256) ||
		now.Sub(at) > adoptPreparedAge || at.Sub(now) > 5*time.Minute {
		return AdoptPrepared{}, ErrAdoptNotPrepared
	}
	return p, nil
}

// AdoptPrepareEnv is what `adopt prepare` needs beyond the reads of `check`.
type AdoptPrepareEnv struct {
	AdoptCheckEnv
	// Guard holds the work directory and the directory of the units.
	Guard AdoptPaths
	// Uptime is the time since boot, the clock of the scratch's timer; nil reads /proc/uptime.
	Uptime func() (time.Duration, error)
	// Trusted is ReleaseTree.Trusted: nil asks for root's files.
	Trusted func(os.FileInfo) bool
	// Out gets a line for each part that takes time; nil says nothing.
	Out io.Writer
}

// AdoptPrepareReport is the report of the checks, with what the steps after them added.
type AdoptPrepareReport struct {
	AdoptReport
	// Prepared is prepared.json as it was written, nil when the run was refused.
	Prepared *AdoptPrepared
	// Drift are the rights the live database lacks and DriftSHA256 names the list, accepted or not.
	Drift       []string
	DriftSHA256 string
	// Netplan is the override the new layout would have. It is printed and not applied: `adopt` leaves the network alone.
	Netplan string
}

type adoptPrepare struct {
	env     AdoptPrepareEnv
	r       *AdoptPrepareReport
	archive string
	accept  string

	tree   ReleaseTree
	staged bool // kept is under releases/, put there or found there by this run
	kept   KeptRelease
	schema string
	took   time.Duration
}

func (p *adoptPrepare) say(line string) {
	if p.env.Out != nil {
		fmt.Fprintln(p.env.Out, line)
	}
}

// AdoptPrepare does steps 1 to 7 of 5.1. accept is the SHA-256 of the list of lacking rights the operator has read, or empty.
func AdoptPrepare(ctx context.Context, env AdoptPrepareEnv, archive, accept string) *AdoptPrepareReport {
	p := &adoptPrepare{env: env, r: &AdoptPrepareReport{}, archive: archive, accept: accept}
	// Before anything else: a scratch holds every tenant's data, and a failed unit of its timer would fail the checks.
	left := RemoveAdoptScratch(ctx, env.Run, env.Guard)
	p.r.AdoptReport = *AdoptCheck(ctx, env.AdoptCheckEnv, archive)
	if left != nil {
		p.r.refuse(AdoptScratchLeft, "what an earlier rehearsal left was not removed: "+left.Error())
	}
	if p.r.Adopted {
		return p.r
	}
	p.lastRun()
	if len(p.r.Refused) > 0 {
		return p.r
	}
	for _, step := range []func(context.Context) bool{p.forget, p.unpack, p.images, p.keepImages, p.hostFile, p.rehearse, p.ready, p.write} {
		if ctx.Err() != nil {
			p.r.refuse(AdoptWriteFailed, "the command was stopped")
			break
		}
		if !step(ctx) {
			break
		}
	}
	// A refused release must not stay for a later rollback to find (C3-SEC-8). No release is in use before the conversion, so it
	// goes even when an earlier run of the same FILE put it there.
	if p.staged && p.r.Prepared == nil {
		p.tree.Unstage(p.kept)
	}
	return p.r
}

// lastRun says why the last conversion went back, when one did: a person who prepares a second try should read it first.
func (p *adoptPrepare) lastRun() {
	f := AdoptStore{Dir: p.env.Paths.Ops}.Load()
	if f.Exists && f.Problem == nil && f.State.Result == hostlock.AdoptReverted {
		p.r.note("the last conversion run went back, with the code " + f.State.Code)
	}
}

func (p *adoptPrepare) preparedPath() string {
	return filepath.Join(p.env.Guard.Work, adoptPreparedFile)
}

func (p *adoptPrepare) forget(context.Context) bool {
	err := os.Remove(p.preparedPath())
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err == nil {
		err = flushDir(p.env.Guard.Work)
	}
	if err != nil {
		p.r.refuse(AdoptWriteFailed, "the prepared.json of an earlier run was not removed")
		return false
	}
	return true
}

// unpack is step 2: the release goes to releases/<version> and is verified there. `current` is not linked.
func (p *adoptPrepare) unpack(context.Context) bool {
	refuse := func(word, detail string) bool { p.r.refuse(word, detail); return false }
	root, err := trust.ReadRootFile(filepath.Join(p.env.Paths.Trust, trust.RootFile))
	if err != nil {
		return refuse(AdoptRootInvalid, "the installed root.json does not read")
	}
	tree := ReleaseTree{Opt: p.env.Paths.Opt, Trust: p.env.Paths.Trust, Root: root, Trusted: p.env.Trusted}
	// What a killed unpack left is as large as the release and belongs to nothing. So does a release that an earlier run prepared and
	// nobody started: there is no `current`, so none of them is in use. The one of FILE's name stays for StageFile to judge.
	ents, err := os.ReadDir(tree.releases())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return refuse(AdoptUnpackFailed, "releases/ does not read")
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".unpack-") || (e.IsDir() && e.Name() != p.r.Release) {
			if err := os.RemoveAll(filepath.Join(tree.releases(), e.Name())); err != nil {
				return refuse(AdoptUnpackFailed, "what an earlier run left under releases/ was not removed")
			}
		}
	}
	f, err := os.Open(p.archive)
	if err != nil {
		return refuse(AdoptArchiveInvalid, "the release file is not readable")
	}
	defer f.Close()
	p.say("unpacking the release")
	k, _, err := tree.StageFile(f, p.r.ArchiveSHA256, root, p.env.Now().Unix(), 0)
	switch {
	case errors.Is(err, ErrReleaseNameTaken), errors.Is(err, ErrReleaseOlderBuild), errors.Is(err, ErrReleaseInUse):
		return refuse(AdoptReleaseTaken, "another build of release "+p.r.Release+" is kept under releases/: "+err.Error()+
			"; remove that directory and the images tagged with this version, then prepare again")
	case errors.Is(err, ErrArchiveChanged):
		return refuse(AdoptArchiveInvalid, err.Error())
	case err != nil:
		return refuse(AdoptUnpackFailed, "the release was not unpacked: "+err.Error())
	}
	p.tree, p.kept, p.staged = tree, k, true
	if err := tree.VerifyKept(k); err != nil {
		return refuse(AdoptUnpackFailed, "the unpacked tree does not verify: "+err.Error())
	}
	return true
}

// adoptImages loads through host-adopt.sh: the verbs of host-compose.sh are those of the release in use, and there is none yet.
type adoptImages struct{ run Runner }

func (a adoptImages) Do(ctx context.Context, verb string, args ...string) ([]byte, error) {
	limit := 2 * time.Minute
	if verb == "load" {
		limit = 16 * time.Minute
	}
	out, err := adoptVerb(ctx, a.run, limit, nil, append([]string{verb}, args...)...)
	return []byte(out), err
}

// images is the first half of step 3. The tags of the old panel end in :dev, so an archive that brings anything but
// ctrlz/<name>:<version> is refused before it is loaded: it could replace what the way back starts.
func (p *adoptPrepare) images(ctx context.Context) bool {
	dir := filepath.Join(p.kept.Dir, "images")
	ents, err := os.ReadDir(dir)
	if err != nil {
		p.r.refuse(AdoptImagesFailed, "the release has no images/")
		return false
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".tar") {
			continue
		}
		tags, _, err := ImageIdentity(filepath.Join(dir, e.Name()))
		if err != nil {
			p.r.refuse(AdoptImagesFailed, "the image archive "+e.Name()+" is not readable")
			return false
		}
		for _, tag := range tags {
			// Docker's archive may carry the registry's default name in front of a local one.
			short := strings.TrimPrefix(tag, "docker.io/")
			if !strings.HasPrefix(short, "ctrlz/") || !strings.HasSuffix(short, ":"+p.kept.Name) {
				p.r.refuse(AdoptImagesFailed, "the image archive "+e.Name()+" holds the tag "+tag+", which is not one of release "+p.kept.Name)
				return false
			}
		}
	}
	p.say("loading the images")
	if err := loadImageDir(ctx, adoptImages{p.env.Run}, dir, true); err != nil {
		p.r.refuse(AdoptImagesFailed, err.Error())
		return false
	}
	return true
}

// keepImages is the second half of step 3: the image of every running container gets ctrlz/<service>:pre-adopt.
func (p *adoptPrepare) keepImages(ctx context.Context) bool {
	out, err := adoptVerb(ctx, p.env.Run, 5*time.Minute, nil, "keep-images")
	if err != nil {
		p.r.refuse(AdoptImagesFailed, "the running images were not tagged")
		return false
	}
	var tagged []string
	for _, line := range strings.Split(out, "\n") {
		if service, _, ok := strings.Cut(strings.TrimSpace(line), "|"); ok {
			tagged = append(tagged, service)
		}
	}
	for _, s := range adoptServices() {
		if !slices.Contains(tagged, s) {
			p.r.refuse(AdoptImagesFailed, "no image of the service "+s+" was tagged")
			return false
		}
	}
	return true
}

// hostFile is step 4: the derived firewall.conf is kept in new/ for `start` to compare with what it derives itself.
func (p *adoptPrepare) hostFile(context.Context) bool {
	host, fails := ParseHostFile(p.r.HostFile)
	if len(fails) > 0 || p.r.HostFile == "" {
		p.r.refuse(AdoptInputsUnreadable, "the derived firewall.conf does not read")
		return false
	}
	p.r.Netplan = RenderNetplan(host, nil) // printed and not applied, so by the interface names
	dir := filepath.Join(p.env.Guard.Work, adoptNewDir)
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = WriteAtomic(dir, "firewall.conf", []byte(p.r.HostFile), 0o600, nil)
	}
	if err != nil {
		p.r.refuse(AdoptWriteFailed, "firewall.conf was not written to "+dir)
		return false
	}
	return true
}

// ready is step 6: the copy of the tool that the units run, the units, and the dry run of the way back, so that nothing of it is
// first tried at night. The copy is that of the release just verified.
func (p *adoptPrepare) ready(ctx context.Context) bool {
	p.say("trying the way back")
	guard := AdoptGuard{Paths: p.env.Guard, Run: p.env.Run, State: AdoptStore{Dir: p.env.Paths.Ops}}
	tool, err := readCapped(filepath.Join(p.kept.Dir, "host", "ctrlz"), adoptToolCap)
	if err == nil {
		err = os.MkdirAll(p.env.Guard.Work, 0o700)
	}
	if err == nil {
		err = WriteAtomic(p.env.Guard.Work, filepath.Base(p.env.Guard.Tool()), tool, 0o755, nil)
	}
	if err != nil {
		p.r.refuse(AdoptWriteFailed, "the copy of the tool was not written to "+p.env.Guard.Work)
		return false
	}
	if err := guard.InstallUnits(ctx); err != nil {
		p.r.refuse(AdoptDryRunFailed, "the units of the run were not installed: "+err.Error())
		return false
	}
	if err := AdoptBackDryRun(ctx, p.env); err != nil {
		p.r.refuse(AdoptDryRunFailed, "the way back would not work: "+err.Error())
		return false
	}
	return true
}

// write is step 7.
func (p *adoptPrepare) write(context.Context) bool {
	prepared := AdoptPrepared{
		Release: p.r.Release, ArchiveSHA256: p.r.ArchiveSHA256, RehearsedAt: p.env.Now().UTC().Format(time.RFC3339),
		MigrateSeconds: int(p.took.Seconds()), SchemaSHA256: p.schema, DriftSHA256: p.r.DriftSHA256, Drift: p.r.Drift,
	}
	b, err := json.MarshalIndent(prepared, "", "  ")
	if err == nil {
		err = os.MkdirAll(p.env.Guard.Work, 0o700)
	}
	if err == nil {
		err = WriteAtomic(p.env.Guard.Work, adoptPreparedFile, append(b, '\n'), 0o600, nil)
	}
	if err == nil {
		err = flushDir(p.env.Guard.Work)
	}
	if err != nil {
		p.r.refuse(AdoptWriteFailed, "prepared.json was not written")
		return false
	}
	p.r.Prepared = &prepared
	return true
}
