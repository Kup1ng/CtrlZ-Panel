package hostops

// `ctrlz adopt cleanup` (P7 panel conversion 10, "what is left behind, and until when"). After the commit it removes the old side,
// which holds a second copy of every tenant's data: by hand at any time, and by its own daily timer once remove_after has passed.
// After a run that went back, or a `prepare` that was never started, it removes what is left of those, none of which is tenant data.
//
// adopt.json alone decides which of the two it is, and what goes is a fixed list. After `adopted` no path here reaches releases/ or
// current, whatever `ctrlz upgrade` did in the meantime. It may be cut anywhere and run again.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

const (
	// adoptCleanupGrace is how long past remove_after `doctor` waits before it fails a row: the timer asks once a day, up to half
	// an hour late.
	adoptCleanupGrace = 25 * time.Hour
	// adoptRemoveLimit is the removal of one old volume, which may hold many small files. The script has its own limit below it.
	adoptRemoveLimit  = 11 * time.Minute
	adoptImagesLimit  = 5 * time.Minute
	adoptCleanupQuick = time.Minute
)

// adoptOldTree are the top-level entries of the old checkout (09ed8b57) in /opt/ctrlz. They are named one by one, so that
// releases/, current and anything a person put there stay.
func adoptOldTree() []string {
	return []string{".claude", ".dockerignore", ".gitattributes", ".githooks", ".gitignore", ".gitleaks.toml", ".mcp.json", ".npmrc",
		"README.md", "api", "apps", "cmd", "codegraph.json", "content", "deploy", "docs", "eslint.config.mjs", "go.mod", "go.sum",
		"internal", "migrations", "mutants.yaml", "package.json", "packages", "pnpm-lock.yaml", "pnpm-workspace.yaml", "scripts",
		"shared", "tools", "tsconfig.base.json"}
}

// adoptOldTags are the image names of the old panel: what its Compose file built, and the second names `prepare` gave.
func adoptOldTags() []string {
	tags := []string{"ctrlz/panel:dev", "ctrlz/web-panel:dev", "ctrlz/web-admin:dev"}
	for _, s := range adoptServices() {
		tags = append(tags, "ctrlz/"+s+adoptOldTag)
	}
	return tags
}

// AdoptCleanup is `adopt cleanup`. byTimer is the run of the daily unit, which leaves the old side until remove_after. The caller
// holds the host lock.
func AdoptCleanup(ctx context.Context, env AdoptWindowEnv, byTimer bool) error {
	store, guard := env.store(), env.guard()
	f := store.Load()
	if !f.Exists {
		any, err := adoptAnything(env)
		if err != nil {
			return err
		}
		if !any {
			env.say("adopt cleanup: there is nothing to clean up")
			return nil
		}
	}
	v, err := guard.Verdict()
	if err != nil {
		return err
	}
	if v.Action != AdoptNothing {
		return fmt.Errorf("%w: %s", ErrAdoptRunOpen, v.Say)
	}
	// A scratch holds every tenant's data, and its units would be left to nobody.
	sctx, cancel := context.WithTimeout(ctx, adoptImagesLimit)
	err = RemoveAdoptScratch(sctx, env.Run, env.Guard)
	cancel()
	if err != nil {
		return fmt.Errorf("adopt cleanup: what a rehearsal left was not removed: %w", err)
	}
	// A job that `start` has started and that has written nothing yet would find its release gone.
	state, err := guard.activeState(ctx, AdoptJobUnit)
	if err != nil {
		return err
	}
	if !stopped(state) {
		return fmt.Errorf("%w: %s is %s", ErrAdoptRunOpen, AdoptJobUnit, state)
	}
	// Read again: the decision above was made on the file as it is now.
	if f = store.Load(); f.Exists && f.State.Result == hostlock.AdoptAdopted {
		return adoptCleanupOld(ctx, env, f.State, byTimer)
	}
	if byTimer {
		env.say("adopt cleanup: the panel was not adopted, so the timer has nothing to remove")
		return nil
	}
	return adoptCleanupUnused(ctx, env, f.Exists)
}

// adoptAnything says something of a conversion is on a host that has no adopt.json. It asks no program, so that the command on a
// host that never saw `adopt` does nothing at all.
func adoptAnything(env AdoptWindowEnv) (bool, error) {
	paths := []string{env.Guard.Work}
	for _, u := range []string{AdoptJobUnit, AdoptBackUnit, AdoptDeadlineUnit, AdoptCleanupUnit, AdoptCleanupTimer,
		AdoptScratchService, AdoptScratchTimer} {
		paths = append(paths, env.Guard.unit(u))
	}
	paths = append(paths, env.Guard.bootRuleFile())
	for _, p := range paths {
		there, err := present(p)
		if err != nil || there {
			return there, err
		}
	}
	installed, err := adoptInstalled(env)
	if err != nil || installed {
		return false, err
	}
	releases, err := adoptReleaseDirs(env)
	return len(releases) > 0, err
}

// adoptInstalled says this host runs a release layout: `current` is there, or versions.json names a release.
func adoptInstalled(env AdoptWindowEnv) (bool, error) {
	there, err := present(filepath.Join(env.Paths.Opt, "current"))
	if err != nil || there {
		return there, err
	}
	v, err := trust.ReadVersions(env.Host.Trust)
	if err != nil {
		return false, fmt.Errorf("versions.json does not read: %w", err)
	}
	return v.Panel != "", nil
}

// adoptReleaseDirs are the directories under releases/, what a cut unpack left among them.
func adoptReleaseDirs(env AdoptWindowEnv) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(env.Paths.Opt, "releases"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// adoptLeftBehind names what a run that went back, or a `prepare` that was never started, left on this host.
func adoptLeftBehind(env AdoptWindowEnv) []string {
	var out []string
	if installed, err := adoptInstalled(env); err == nil && !installed {
		dirs, _ := adoptReleaseDirs(env)
		for _, d := range dirs {
			out = append(out, filepath.Join(env.Paths.Opt, "releases", d))
		}
	}
	for _, p := range []string{filepath.Join(env.Guard.Work, adoptPreparedFile), env.Guard.Tool(),
		env.Guard.unit(AdoptBackUnit), env.Guard.unit(AdoptJobUnit), env.Guard.unit(AdoptDeadlineUnit)} {
		if fileThere(p) {
			out = append(out, p)
		}
	}
	return out
}

// adoptCleanupOld removes the old side of an adopted panel.
func adoptCleanupOld(ctx context.Context, env AdoptWindowEnv, st AdoptState, byTimer bool) error {
	store := env.store()
	// The event of the conversion comes first: nothing is removed while it cannot be written.
	if st.NotePending {
		if env.Rec == nil {
			return errors.New("adopt cleanup: the audit event of the conversion cannot be written here, so nothing is removed")
		}
		ectx, cancel := context.WithTimeout(ctx, adoptCleanupQuick)
		err := env.Rec.NoteErr(ectx, EventReleaseUpgraded, map[string]string{"from": "none", "to": st.Release})
		cancel()
		if err != nil {
			return fmt.Errorf("adopt cleanup: the audit event of the conversion was not written, so nothing is removed: %w", err)
		}
		if _, err := store.Update(ctx, func(s *AdoptState) { s.NotePending = false }); err != nil {
			return fmt.Errorf("adopt cleanup: noting the audit event: %w", err)
		}
	}
	if st.RemovedAt != "" {
		env.say("adopt cleanup: the old panel's files were removed at %s", st.RemovedAt)
		return adoptCleanupEnd(ctx, env, false)
	}
	if byTimer {
		after, err := time.Parse(time.RFC3339, st.RemoveAfter)
		if err != nil {
			return errors.New("adopt cleanup: adopt.json names no time after which the old files go")
		}
		if env.Now().Before(after) {
			env.say("adopt cleanup: the old panel's files are kept until %s", st.RemoveAfter)
			return nil
		}
	}

	// The volumes: every tenant's data, a second time.
	out, err := adoptVerb(ctx, env.Run, adoptCleanupQuick, nil, "pre-list")
	if err != nil {
		return fmt.Errorf("adopt cleanup: %w", err)
	}
	for _, name := range strings.Fields(out) {
		env.say("adopt cleanup: removing the old volume %s", name)
		if _, err := adoptVerb(ctx, env.Run, adoptRemoveLimit, nil, "pre-remove", name); err != nil {
			return fmt.Errorf("adopt cleanup: %w", err)
		}
	}
	// The end takes the timer and the tool away, so a volume that the list above did not have would keep its copy of every tenant's
	// data with nothing left to remove it. The disk is asked again before that.
	if out, err = adoptVerb(ctx, env.Run, adoptCleanupQuick, nil, "pre-list"); err != nil {
		return fmt.Errorf("adopt cleanup: %w", err)
	}
	if left := strings.Fields(out); len(left) > 0 {
		return fmt.Errorf("adopt cleanup: still set aside after the removal, run it again: %s", strings.Join(left, ", "))
	}

	// The files, each at its fixed place. A link is not followed and not removed: somebody put it there.
	var refused []string
	remove := func(path string, dirs bool) error {
		fi, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !(fi.Mode().IsRegular() || dirs && fi.IsDir()) {
			refused = append(refused, path)
			return nil
		}
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("removing %s: %w", path, err)
		}
		return nil
	}
	old := env.Paths.Opt
	if err := remove(filepath.Join(old, "secrets"), true); err != nil {
		return err
	}
	// The old .env has its own line: it must be a plain file even though the tree around it goes.
	if err := remove(filepath.Join(old, "deploy", "compose", ".env"), false); err != nil {
		return err
	}
	for _, name := range adoptOldTree() {
		if err := remove(filepath.Join(old, name), true); err != nil {
			return err
		}
	}
	if err := adoptRemoveHandMade(ctx, env, remove); err != nil {
		return err
	}
	// The images after the files: a name that does not go is not worth keeping the data for.
	if _, err := adoptVerb(ctx, env.Run, adoptImagesLimit, nil, append([]string{"tags-remove"}, adoptOldTags()...)...); err != nil {
		return fmt.Errorf("adopt cleanup: %w", err)
	}
	if len(refused) > 0 {
		return fmt.Errorf("adopt cleanup: not removed, since it is not the plain file or directory that was expected: %s",
			strings.Join(refused, ", "))
	}
	return adoptCleanupEnd(ctx, env, true)
}

// adoptRemoveHandMade takes away what the hand-made host layer had beside the release's: its check, its loader and the check's unit.
func adoptRemoveHandMade(ctx context.Context, env AdoptWindowEnv, remove func(string, bool) error) error {
	h := env.Host.HostTool
	units, err := filepath.Glob(filepath.Join(h.SystemdDir, "ctrlz-firewall-check*"))
	if err != nil {
		return err
	}
	for _, u := range units {
		if adoptIsUnit(filepath.Base(u)) {
			if _, err := env.systemctl(ctx, "disable", "--now", filepath.Base(u)); err != nil {
				return err
			}
		}
		if err := remove(u, false); err != nil {
			return err
		}
	}
	tools, err := filepath.Glob(filepath.Join(filepath.Dir(h.Tool), "ctrlz-firewall-check*"))
	if err != nil {
		return err
	}
	for _, p := range append(tools, filepath.Join(filepath.Dir(h.FallbackFile), "fw-load")) {
		if err := remove(p, false); err != nil {
			return err
		}
	}
	if len(units) > 0 {
		if _, err := env.systemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
	}
	return nil
}

func (env AdoptWindowEnv) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, adoptCleanupQuick)
	defer cancel()
	out, err := env.Run.Run(ctx, "systemctl", args...)
	if err != nil {
		return out, fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

// adoptCleanupEnd removes what only `adopt` used: the units of 6.1, the cleanup timer, the work directory with the copy of the tool
// and the room put by. The timer goes before the tool it runs, so that a cut leaves no unit that fails every day. removed_at is
// written last, when note says so: until it is there, `doctor` asks for another run.
func adoptCleanupEnd(ctx context.Context, env AdoptWindowEnv, note bool) error {
	guard := env.guard()
	if err := guard.RemoveUnits(ctx); err != nil {
		return fmt.Errorf("adopt cleanup: the units: %w", err)
	}
	if err := adoptDisarmCleanup(ctx, env); err != nil {
		return fmt.Errorf("adopt cleanup: its timer: %w", err)
	}
	if err := os.RemoveAll(env.Guard.Work); err != nil {
		return fmt.Errorf("adopt cleanup: removing %s: %w", env.Guard.Work, err)
	}
	env.store().dropReserve()
	if note {
		if _, err := env.store().Update(ctx, func(s *AdoptState) { s.RemovedAt = env.Now().UTC().Format(time.RFC3339) }); err != nil {
			return fmt.Errorf("adopt cleanup: writing removed_at: %w", err)
		}
	}
	env.say("adopt cleanup: done")
	return nil
}

// adoptDisarmCleanup takes the daily timer away, when there is one.
func adoptDisarmCleanup(ctx context.Context, env AdoptWindowEnv) error {
	timer, err := present(env.Guard.unit(AdoptCleanupTimer))
	if err != nil {
		return err
	}
	service, err := present(env.Guard.unit(AdoptCleanupUnit))
	if err != nil || !timer && !service {
		return err
	}
	if timer {
		if _, err := env.systemctl(ctx, "disable", "--now", AdoptCleanupTimer); err != nil {
			return err
		}
	}
	for _, u := range []string{AdoptCleanupTimer, AdoptCleanupUnit} {
		if err := os.Remove(env.Guard.unit(u)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	_, err = env.systemctl(ctx, "daemon-reload")
	return err
}

// adoptCleanupUnused removes what is left of a run that went back or of a `prepare` that was never started: the release and its
// images, prepared.json, the units and the copy of the tool. A release that a release layout on this host may use is left.
func adoptCleanupUnused(ctx context.Context, env AdoptWindowEnv, recorded bool) error {
	installed, err := adoptInstalled(env)
	if err != nil {
		return fmt.Errorf("adopt cleanup: %w", err)
	}
	dirs, err := adoptReleaseDirs(env)
	if err != nil {
		return fmt.Errorf("adopt cleanup: %w", err)
	}
	switch {
	case installed && len(dirs) > 0:
		env.say("adopt cleanup: a release is installed on this host, so releases/ stays as it is: %s", strings.Join(dirs, ", "))
	case !installed:
		for _, d := range dirs {
			dir := filepath.Join(env.Paths.Opt, "releases", d)
			if tags := imageTags(dir); len(tags) > 0 && !strings.HasPrefix(d, ".") {
				ictx, cancel := context.WithTimeout(ctx, adoptImagesLimit)
				err := env.Script.Do(ictx, "image-rm", dir, tags...)
				cancel()
				if err != nil {
					return fmt.Errorf("adopt cleanup: the images of %s were not removed: %w", d, err)
				}
			}
			env.say("adopt cleanup: removing the release %s", d)
			if err := os.RemoveAll(dir); err != nil {
				return fmt.Errorf("adopt cleanup: removing %s: %w", dir, err)
			}
		}
		// The second names `prepare` gave the old images. A name that is the last of an image in use is refused by Docker, which is
		// as good.
		tags := []string{"tags-remove"}
		for _, s := range adoptServices() {
			tags = append(tags, "ctrlz/"+s+adoptOldTag)
		}
		if _, err := adoptVerb(ctx, env.Run, adoptImagesLimit, nil, tags...); err != nil {
			env.say("adopt cleanup: a :pre-adopt name stays: %v", err)
		}
	}
	return adoptCleanupEnd(ctx, env, recorded)
}
