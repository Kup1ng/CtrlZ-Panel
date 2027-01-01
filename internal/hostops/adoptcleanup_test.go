package hostops

// `ctrlz adopt cleanup` (P7 panel conversion 10) on the model of windowRig: what goes after the commit and when, what never does,
// what is left of a run that went back or was never started, and the row of `doctor`.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// seedOldSide writes some of what the old checkout holds beside what the rig has: a file, a dot file and a directory of its tree,
// and the lock a domain change left beside .env.
func (h *windowRig) seedOldSide() {
	opt := h.env.Paths.Opt
	writeAt(h.t, filepath.Join(opt, "go.mod"), "module old\n")
	writeAt(h.t, filepath.Join(opt, ".gitignore"), "bin\n")
	writeAt(h.t, filepath.Join(opt, "shared", "gen", "x.go"), "package gen\n")
	writeAt(h.t, filepath.Join(opt, "deploy", "compose", ".env.domain-apply.lock"), "")
}

// adoptedRig is a panel that was converted, with the old side kept.
func adoptedRig(t *testing.T) *windowRig {
	t.Helper()
	h := newWindowRig(t)
	h.start()
	if err, _ := h.job(0); err != nil {
		t.Fatal(err)
	}
	h.seedOldSide()
	h.window = nil
	return h
}

func (h *windowRig) cleanup(byTimer bool, killAt int) (err error, killed bool) {
	h.ticks, h.killAt, h.window = 0, killAt, nil
	defer func() {
		h.killAt = 0
		if r := recover(); r != nil {
			if r != errKilled {
				panic(r)
			}
			killed = true
		}
	}()
	return AdoptCleanup(context.Background(), h.wenv, byTimer), false
}

func there(p ...string) bool {
	_, err := os.Lstat(filepath.Join(p...))
	return err == nil
}

// oldSideKept says that nothing of the old side was touched.
func (h *windowRig) oldSideKept() bool {
	opt := h.env.Paths.Opt
	return len(h.aside()) == len(adoptPlaces()) && there(opt, "secrets", "kek_root") && there(opt, "deploy", "compose", ".env") &&
		there(opt, "go.mod") && len(h.removed) == 0
}

// oldSideGone checks everything a cleanup removes after an adopted run, and that the release and what it uses stayed.
func (h *windowRig) oldSideGone(what string) {
	h.t.Helper()
	t := h.t
	opt := h.env.Paths.Opt
	if a := h.aside(); len(a) > 0 {
		t.Errorf("%s: old volumes stay: %v", what, a)
	}
	for _, gone := range []string{
		filepath.Join(opt, "secrets"), filepath.Join(opt, "deploy"), filepath.Join(opt, "go.mod"), filepath.Join(opt, ".gitignore"),
		filepath.Join(opt, "shared"), filepath.Join(h.root, "sbin", "ctrlz-firewall-check"), filepath.Join(h.root, "lib", "fw-load"),
		filepath.Join(h.penv.Guard.SystemdDir, "ctrlz-firewall-check.service"), h.penv.Guard.Work,
		h.penv.Guard.unit(AdoptBackUnit), h.penv.Guard.unit(AdoptJobUnit), h.penv.Guard.unit(AdoptDeadlineUnit),
		h.penv.Guard.unit(AdoptCleanupTimer), h.penv.Guard.unit(AdoptCleanupUnit),
		filepath.Join(h.env.Paths.Ops, adoptReserveFile),
	} {
		if there(gone) {
			t.Errorf("%s: %s stays", what, gone)
		}
	}
	for _, kept := range []string{
		filepath.Join(opt, "releases", "26.12.1"), filepath.Join(opt, "current"), filepath.Join(h.env.Paths.Secrets, "kek_root"),
		filepath.Join(h.penv.Guard.SystemdDir, "ctrlz-firewall.service"), filepath.Join(h.root, "lib", "firewall-fallback.nft"),
		h.wenv.store().Path(),
	} {
		if !there(kept) {
			t.Errorf("%s: %s is gone", what, kept)
		}
	}
	if h.guard.enabled[AdoptCleanupTimer] {
		t.Errorf("%s: the cleanup timer is still enabled", what)
	}
	for _, tag := range []string{"ctrlz/panel:dev", "ctrlz/web-panel:dev", "ctrlz/web-admin:dev", "ctrlz/api:pre-adopt", "ctrlz/postgres:pre-adopt"} {
		if !slices.Contains(h.removed, tag) {
			t.Errorf("%s: the image name %s was not removed: %v", what, tag, h.removed)
		}
	}
	if slices.ContainsFunc(h.removed, func(tag string) bool { return strings.Contains(tag, "26.12.1") }) {
		t.Errorf("%s: an image of the release was removed: %v", what, h.removed)
	}
	if st := h.state(); st.RemovedAt == "" || st.NotePending {
		t.Errorf("%s: state %+v", what, st)
	}
}

// The old side stays until remove_after for the timer, and the event of the conversion is written before anything goes: while it
// cannot be written nothing is removed. Mutations: removing first; a timer that does not wait; clearing note_pending without the
// event.
func TestAdoptCleanupWaitsAndWritesTheEventFirst(t *testing.T) {
	h := newWindowRig(t)
	h.start()
	h.broken = "note"
	if err, _ := h.job(0); err != nil {
		t.Fatal(err)
	}
	h.seedOldSide()
	if b, err := os.ReadFile(h.penv.Guard.unit(AdoptCleanupUnit)); err != nil || !strings.Contains(string(b), " adopt cleanup --timer\n") {
		t.Errorf("the timer's service: %v\n%s", err, b)
	}
	for _, byTimer := range []bool{true, false} {
		if err, _ := h.cleanup(byTimer, 0); err == nil || !h.oldSideKept() || !h.state().NotePending {
			t.Errorf("an event that cannot be written, by timer %v: %v", byTimer, err)
		}
	}
	h.broken = ""
	h.events = nil
	if err, _ := h.cleanup(true, 0); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.events, []string{"release.upgraded none 26.12.1"}) || h.state().NotePending || !h.oldSideKept() {
		t.Errorf("before remove_after: events %v, state %+v", h.events, h.state())
	}
	h.now = h.now.Add(adoptKeepOld + time.Hour)
	if err, _ := h.cleanup(true, 0); err != nil {
		t.Fatal(err)
	}
	h.oldSideGone("by the timer")
	if len(h.events) != 1 {
		t.Errorf("the event was written again: %v", h.events)
	}
	// Run again it asks Docker for nothing and removes nothing.
	if err, _ := h.cleanup(false, 0); err != nil || slices.ContainsFunc(h.window, func(c string) bool {
		return strings.HasPrefix(c, "script pre-") || strings.HasPrefix(c, "script tags-")
	}) {
		t.Errorf("a second run: %v\n%s", err, strings.Join(h.window, "\n"))
	}
}

// By hand it goes at once, and a run killed at any call goes on from where it stood. Mutations: by hand waiting for remove_after;
// a step that can not be run over its own half; removed_at before everything is gone.
func TestAdoptCleanupByHandAndKilled(t *testing.T) {
	probe := adoptedRig(t)
	if err, _ := probe.cleanup(false, 0); err != nil {
		t.Fatal(err)
	}
	probe.oldSideGone("by hand")
	total := probe.ticks
	if total < 10 {
		t.Fatalf("only %d outside calls", total)
	}
	for kill := 1; kill <= total; kill++ {
		t.Run(strconv.Itoa(kill), func(t *testing.T) {
			t.Parallel()
			h := adoptedRig(t)
			if _, killed := h.cleanup(false, kill); !killed {
				t.Fatal("the cleanup ended first")
			}
			where := "kill at " + h.window[len(h.window)-1]
			if h.state().RemovedAt != "" {
				t.Errorf("%s: removed_at before the end", where)
			}
			if err, _ := h.cleanup(false, 0); err != nil {
				t.Fatalf("%s: run again: %v", where, err)
			}
			h.oldSideGone(where)
		})
	}
}

// A list that missed one volume would leave a copy of every tenant's data behind a cleanup that takes its own timer and tool away
// and says the old files are gone. The disk is asked again before that. Mutations: no second look; marking the run removed before it;
// asking cleanup's list for all eight volumes, which would stop it for ever over one that is gone.
func TestAdoptCleanupLooksAgainBeforeItsEnd(t *testing.T) {
	h := adoptedRig(t)
	h.shortLists = 1
	err, _ := h.cleanup(false, 0)
	if err == nil || !strings.Contains(err.Error(), "still set aside") || !strings.Contains(err.Error(), adoptPlaces()[0]) {
		t.Fatalf("a short list: %v", err)
	}
	if h.state().RemovedAt != "" || len(h.aside()) != 1 || !there(h.penv.Guard.Tool()) || !h.guard.enabled[AdoptCleanupTimer] {
		t.Errorf("after it: removed_at %q, still renamed %v, the tool %v", h.state().RemovedAt, h.aside(), there(h.penv.Guard.Tool()))
	}
	if !slices.Contains(h.window, "script pre-list") {
		t.Errorf("cleanup asked for another list:\n%s", strings.Join(h.window, "\n"))
	}
	if err, _ := h.cleanup(false, 0); err != nil {
		t.Fatal(err)
	}
	h.oldSideGone("run again")
}

// Each name must be a plain file or directory at its fixed place. A link is refused and named, what it points at stays, and the
// rest goes; the run is not marked done. Mutations: following the link; stopping at it; writing removed_at over it.
func TestAdoptCleanupRefusesALink(t *testing.T) {
	h := adoptedRig(t)
	outside := filepath.Join(t.TempDir(), "outside")
	writeAt(t, outside, "not ours\n")
	link := filepath.Join(h.env.Paths.Opt, "README.md")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	err, _ := h.cleanup(false, 0)
	if err == nil || !strings.Contains(err.Error(), link) {
		t.Fatalf("a link: %v", err)
	}
	if !there(link) || !there(outside) || len(h.aside()) != 0 || there(h.env.Paths.Opt, "go.mod") {
		t.Error("the link was followed or removed, or the rest stayed")
	}
	if h.state().RemovedAt != "" || !h.guard.enabled[AdoptCleanupTimer] {
		t.Error("the run is marked done over what was refused")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err, _ := h.cleanup(false, 0); err != nil {
		t.Fatal(err)
	}
	h.oldSideGone("after the link")
}

// adopt.json alone says what goes: after `adopted` neither releases/ nor current is touched, whatever `upgrade` did since (F21).
// Mutation: removing the releases that `current` does not name, which takes the one a rollback needs.
func TestAdoptCleanupLeavesTheReleases(t *testing.T) {
	h := adoptedRig(t)
	next := filepath.Join(h.env.Paths.Opt, "releases", "26.12.2")
	writeAt(t, filepath.Join(next, "release.json"), "{}")
	// Removed first: Windows does not rename a link over one that names a directory.
	if err := os.Remove(filepath.Join(h.env.Paths.Opt, "current")); err != nil {
		t.Fatal(err)
	}
	if err := setLink(filepath.Join(h.env.Paths.Opt, "current"), next); err != nil {
		t.Fatal(err)
	}
	if err, _ := h.cleanup(false, 0); err != nil {
		t.Fatal(err)
	}
	h.oldSideGone("after an upgrade")
	if !there(next, "release.json") {
		t.Error("the release of the upgrade is gone")
	}
	for _, name := range adoptOldTree() {
		if name == "releases" || name == "current" {
			t.Errorf("%s is on the list of the old tree", name)
		}
	}
}

// After a run that went back, and after a `prepare` that was never started, the release, its images, prepared.json, the units and
// the tool copy go by hand, and nothing of the old panel does. The timer removes nothing there. A release that a release layout on
// this host may use stays. Mutations: removing any of the old side; the timer removing; removing an installed release.
func TestAdoptCleanupAfterNoConversion(t *testing.T) {
	cases := []struct {
		name      string
		setup     func(h *windowRig)
		installed bool
	}{
		{name: "went back", setup: func(h *windowRig) { h.failLate(); h.back() }},
		{name: "never started", setup: func(*windowRig) {}},
		{name: "a release is installed", setup: func(h *windowRig) {
			if err := setLink(filepath.Join(h.env.Paths.Opt, "current"), filepath.Join(h.env.Paths.Opt, "releases", "26.12.1")); err != nil {
				h.t.Fatal(err)
			}
		}, installed: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newWindowRig(t)
			c.setup(h)
			release := filepath.Join(h.env.Paths.Opt, "releases", "26.12.1")
			before := h.hostFiles()
			if err, _ := h.cleanup(true, 0); err != nil || !there(release) || !there(h.penv.Guard.Tool()) {
				t.Fatalf("the timer: %v", err)
			}
			if err, _ := h.cleanup(false, 0); err != nil {
				t.Fatal(err)
			}
			if there(release) != c.installed {
				t.Errorf("the release is there: %v", there(release))
			}
			if got := slices.Contains(h.removed, "ctrlz/panel:26.12.1"); got == c.installed {
				t.Errorf("the images of the release: %v", h.removed)
			}
			for _, gone := range []string{h.penv.Guard.Work, h.penv.Guard.unit(AdoptBackUnit)} {
				if there(gone) {
					t.Errorf("%s stays", gone)
				}
			}
			now := h.hostFiles()
			for name, text := range before {
				if now[name] != text {
					t.Errorf("%s of the old panel changed", name)
				}
			}
			if !h.oldContainers || !there(h.env.Paths.Opt, "secrets", "kek_root") {
				t.Error("the old panel was touched")
			}
			if f := h.wenv.store().Load(); f.Exists && f.State.RemovedAt == "" {
				t.Errorf("removed_at is not written: %+v", f.State)
			}
			s, err := ReadAdoptStatus(context.Background(), h.wenv)
			if err != nil || len(s.Left) != 0 {
				t.Errorf("status still names %v, %v", s.Left, err)
			}
		})
	}
}

// Over an open run, and over a job that was started and has written nothing yet, nothing is removed. Mutation: cleaning by the
// names on the disk, which takes the release from under the run.
func TestAdoptCleanupRefusesAnOpenRun(t *testing.T) {
	h := newWindowRig(t)
	release := filepath.Join(h.env.Paths.Opt, "releases", "26.12.1")
	h.start()
	if err, _ := h.cleanup(false, 0); !errors.Is(err, ErrAdoptRunOpen) || !there(release) || !there(h.penv.Guard.Tool()) {
		t.Errorf("over a job that is starting: %v", err)
	}
	h.broken = "audit"
	if err, _ := h.job(0); err == nil {
		t.Fatal("the run succeeded")
	}
	if err, _ := h.cleanup(false, 0); !errors.Is(err, ErrAdoptRunOpen) || !there(release) || len(h.aside()) != len(adoptPlaces()) {
		t.Errorf("over an open run: %v", err)
	}
}

// `doctor` fails a row when the old side is past its end, and has no row on a host that never converted. Mutation: a row that is
// always green, or red before the timer had its turn.
func TestAdoptDoctorRow(t *testing.T) {
	h := newWindowRig(t)
	row := func() []DoctorCheck {
		d := &doctor{env: DoctorEnv{Paths: InstallPaths{HostTool: HostPaths{OpsDir: h.env.Paths.Ops}}, Now: func() time.Time { return h.now }}}
		d.adopt()
		return d.out
	}
	if r := row(); len(r) != 0 {
		t.Errorf("no record: %+v", r)
	}
	h.start()
	if err, _ := h.job(0); err != nil {
		t.Fatal(err)
	}
	for after, ok := range map[time.Duration]bool{time.Hour: true, adoptKeepOld + time.Hour: true, adoptKeepOld + 48*time.Hour: false} {
		start := h.now
		h.now = start.Add(after)
		if r := row(); len(r) != 1 || r[0].OK != ok {
			t.Errorf("after %s: %+v", after, r)
		}
		h.now = start
	}
	h.now = h.now.Add(adoptKeepOld + 48*time.Hour)
	if err, _ := h.cleanup(false, 0); err != nil {
		t.Fatal(err)
	}
	if r := row(); len(r) != 1 || !r[0].OK {
		t.Errorf("after the cleanup: %+v", r)
	}
}
