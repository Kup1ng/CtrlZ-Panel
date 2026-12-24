package hostops

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/adoptscript"
)

// imageArchive is a `docker save` file as ImageIdentity reads it.
func imageArchive(t *testing.T, tag, id string) string {
	t.Helper()
	b, err := json.Marshal([]map[string]any{{"Config": "blobs/sha256/" + id, "RepoTags": []string{tag}}})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	if err := w.WriteHeader(&tar.Header{Name: "manifest.json", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(b))}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

const (
	adoptPanelImage = "1111111111111111111111111111111111111111111111111111111111111111"
	adoptPGImage    = "2222222222222222222222222222222222222222222222222222222222222222"
	adoptDumpSchema = "CREATE TABLE ctrlz.tenants (\n    id uuid\n);\nGRANT SELECT,INSERT ON TABLE ctrlz.bundle_requests TO ctrlz_admin;\n"
	adoptDumpRoles  = "CREATE ROLE ctrlz_tenant;\nCREATE ROLE ctrlz_admin;\n"
)

// prepRig is the host of adoptRig with a model of what `prepare` changes: the images of docker, the scratch of a rehearsal and the
// units of its timer. The reads of `check` are the adoptRig's.
//
// The model of the script's verbs is this test's own; that the verbs do what it says is TestHostAdoptScriptPrepareVerbs of
// internal/lint (the calls, against a stub docker) and the adopt-* checks of scripts/adoptlab/old-layout.sh (a real docker).
type prepRig struct {
	*adoptRig
	penv   AdoptPrepareEnv
	images map[string]string // tag to id
	kept   []string          // services tagged pre-adopt

	// The scratch: what of it exists.
	runDir, container, volume, tenantData bool
	kind                                  string
	// The units, as systemd holds them. retrying is a removal that failed and waits for its next try (Restart=on-failure): only a
	// `stop` of the service ends the wait.
	enabled, active bool
	retrying        bool
	loaded          map[string]bool
	at, up          time.Duration
	now             time.Time

	// What the rehearsal answers.
	before, after      string
	liveSchema         string
	migrateTook        time.Duration
	failVerb, failText string
	dockerDown         bool
	timerDead          bool
	// dropImage is a tag that is gone by the time somebody asks for it, and afterRehearsal what happens to the host behind the
	// rehearsal's last verb.
	dropImage      string
	afterRehearsal func()

	// The kill: the outside call at which the process dies, after that call has done its work.
	killAt, ticks int
	log           []string
}

func newPrepRig(t *testing.T) *prepRig {
	t.Helper()
	h := &prepRig{adoptRig: newAdoptRig(t), images: map[string]string{}, loaded: map[string]bool{}, up: 5000 * time.Second, now: installNow,
		before: "2|2|2|2|2|2|2|2\n", liveSchema: adoptDumpSchema, migrateTook: 20 * time.Second}
	h.after = h.before
	h.files["deploy/compose/release.yml"] = "services:\n  postgres:\n    image: ctrlz/postgres:26.12.1\n  migrate:\n    image: ctrlz/panel:26.12.1\n"
	h.files["images/panel.tar"] = imageArchive(t, "ctrlz/panel:26.12.1", adoptPanelImage)
	h.files["images/postgres.tar"] = imageArchive(t, "ctrlz/postgres:26.12.1", adoptPGImage)
	h.archive = h.kit.panelArchive(t, h.files)
	h.env.Run = h
	h.env.Now = func() time.Time { return h.now }
	h.env.Paths.Scratch = filepath.Join(h.root, "run", "ctrlz-adopt-scratch")
	h.penv = AdoptPrepareEnv{
		AdoptCheckEnv: h.env,
		Guard:         AdoptPaths{Work: filepath.Join(h.root, "work"), SystemdDir: filepath.Join(h.root, "systemd")},
		Uptime:        func() (time.Duration, error) { return h.up, nil },
		Trusted:       func(os.FileInfo) bool { return true },
	}
	return h
}

func (h *prepRig) prepare(accept string) *AdoptPrepareReport {
	return AdoptPrepare(context.Background(), h.penv, h.archive, accept)
}

func (h *prepRig) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return h.RunStdin(ctx, nil, name, args...)
}

// scratchThere says something of a scratch exists on the model.
func (h *prepRig) scratchThere() bool { return h.runDir || h.container || h.volume }

func (h *prepRig) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	h.ticks++
	h.log = append(h.log, adoptCallName(name, args))
	out, err := h.answer(ctx, in, name, args...)
	// Whatever the tool does, a scratch exists only while the timer that removes it waits and its service is enabled for a boot.
	if h.scratchThere() && (!h.active || !h.enabled) {
		h.t.Errorf("after %q a scratch exists with no timer that would remove it", h.log[len(h.log)-1])
	}
	if h.ticks == h.killAt {
		panic(errKilled)
	}
	return out, err
}

func adoptCallName(name string, args []string) string {
	if name == "sh" && len(args) >= 4 {
		return "script " + strings.Join(args[3:], " ")
	}
	return name + " " + strings.Join(args, " ")
}

func (h *prepRig) answer(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	switch {
	case name == "systemctl" && len(args) > 0 && (args[0] == "daemon-reload" || strings.Contains(strings.Join(args, " "), "ctrlz-adopt-scratch")):
		return h.systemctl(args)
	case name != "sh":
		return h.adoptRig.RunStdin(ctx, in, name, args...)
	}
	if len(args) < 4 || args[0] != "-c" || args[1] != string(adoptscript.Text()) || args[2] != adoptscript.Name {
		h.t.Errorf("sh ran something other than the embedded script")
		return nil, errors.New("not the script")
	}
	verb, rest := args[3], args[4:]
	if _, read := h.out[verb]; read {
		return h.adoptRig.RunStdin(ctx, in, name, args...)
	}
	if verb == h.failVerb {
		return []byte(h.failText), errors.New("verb failed")
	}
	if h.dockerDown && verb != "image-id" {
		return nil, errors.New("docker did not answer")
	}
	no := func() ([]byte, error) { return nil, errors.New("verb " + verb + " out of order") }
	switch verb {
	case "image-id":
		if rest[0] == h.dropImage {
			return []byte("\n"), nil
		}
		return []byte(h.images[rest[0]] + "\n"), nil
	case "load":
		tags, ids, err := ImageIdentity(rest[0])
		if err != nil {
			return nil, err
		}
		for _, tag := range tags {
			for id := range ids {
				h.images[tag] = "sha256:" + id
			}
		}
	case "keep-images":
		h.kept = adoptServices()
		var b strings.Builder
		for _, s := range h.kept {
			h.images["ctrlz/"+s+adoptOldTag] = "sha256:" + adoptPanelImage
			b.WriteString(s + "|sha256:" + adoptPanelImage + "\n")
		}
		return []byte(b.String()), nil
	case "scratch-remove":
		if h.afterRehearsal != nil && slices.Contains(h.log, "script scratch-roles") {
			h.afterRehearsal()
			h.afterRehearsal = nil
		}
		h.runDir, h.container, h.volume, h.tenantData = false, false, false, false
		if err := os.RemoveAll(h.penv.Paths.Scratch); err != nil {
			h.t.Fatal(err)
		}
	case "scratch-make":
		if h.runDir {
			return no()
		}
		h.runDir = true
		if err := os.MkdirAll(h.penv.Paths.Scratch, 0o700); err != nil {
			h.t.Fatal(err)
		}
	case "scratch-env":
		if !h.runDir || in == nil {
			return no()
		}
	case "scratch-db":
		if !h.runDir || h.container || h.volume {
			return no()
		}
		h.kind, h.container, h.volume = rest[0], true, true
	case "scratch-db-remove":
		h.container, h.volume, h.tenantData = false, false, false
	case "scratch-load":
		if !h.container || h.kind != "copy" {
			return no()
		}
		// Tenant data comes in: the timer has its whole 20 minutes from a moment ago.
		if left := h.at - h.up; left < adoptScratchLife {
			h.t.Errorf("the copy started with %s of the timer left", left)
		}
		h.tenantData = true
		// The next try of an earlier removal that was never stopped comes now and takes this rehearsal's scratch.
		if h.retrying {
			h.retrying, h.runDir, h.container, h.volume, h.tenantData = false, false, false, false, false
			return nil, errors.New("the scratch is gone")
		}
	case "scratch-repair":
		if !h.tenantData {
			return no()
		}
	case "scratch-migrate":
		if !h.container {
			return no()
		}
		h.up += time.Minute
		if h.kind == "copy" {
			h.now = h.now.Add(h.migrateTook)
		}
	case "scratch-counts":
		if slices.Contains(h.log, "script scratch-repair") && h.log[len(h.log)-2] != "script scratch-load" {
			return []byte(h.after), nil
		}
		return []byte(h.before), nil
	case "scratch-dump":
		if !h.container {
			return no()
		}
		if h.kind == "copy" {
			return []byte(h.liveSchema), nil
		}
		return []byte(adoptDumpSchema), nil
	case "scratch-roles":
		return []byte(adoptDumpRoles), nil
	case "verify-units":
		if len(rest) != 3 {
			return no()
		}
		for _, unit := range rest {
			if _, err := os.Stat(unit); err != nil {
				return no()
			}
		}
	default:
		h.t.Errorf("a verb the model does not know: %s", verb)
		return no()
	}
	return nil, nil
}

// systemctl is what systemd does with the two units of the scratch.
func (h *prepRig) systemctl(args []string) ([]byte, error) {
	file := func(unit string) string { return filepath.Join(h.penv.Guard.SystemdDir, unit) }
	line := strings.Join(args, " ")
	switch {
	case line == "daemon-reload":
		h.loaded = map[string]bool{}
		for _, u := range []string{AdoptScratchService, AdoptScratchTimer} {
			if _, err := os.Stat(file(u)); err == nil {
				h.loaded[u] = true
			}
		}
		return nil, nil
	case line == "enable "+AdoptScratchService && h.loaded[AdoptScratchService]:
		h.enabled = true
		return nil, nil
	case line == "disable "+AdoptScratchService && h.loaded[AdoptScratchService]:
		h.enabled = false
		return nil, nil
	case line == "stop "+AdoptScratchService && h.loaded[AdoptScratchService]:
		h.retrying = false
		return nil, nil
	case line == "restart "+AdoptScratchTimer && h.loaded[AdoptScratchTimer]:
		b, err := os.ReadFile(file(AdoptScratchTimer))
		if err != nil {
			return nil, err
		}
		m := regexp.MustCompile(`(?m)^OnBootSec=([0-9]+)s$`).FindSubmatch(b)
		if m == nil {
			h.t.Errorf("the timer has no point since boot:\n%s", b)
			return nil, errors.New("bad unit")
		}
		n, _ := strconv.Atoi(string(m[1]))
		h.at, h.active = time.Duration(n)*time.Second, !h.timerDead
		return nil, nil
	case line == "stop "+AdoptScratchTimer && h.loaded[AdoptScratchTimer]:
		h.active = false
		return nil, nil
	case line == "is-enabled "+AdoptScratchService:
		if h.enabled {
			return []byte("enabled\n"), nil
		}
		return []byte("disabled\n"), errors.New("disabled")
	case strings.HasPrefix(line, "show "+AdoptScratchTimer):
		state, sub := "active", "waiting"
		if !h.active {
			state, sub = "inactive", "dead"
		}
		return []byte("ActiveState=" + state + "\nSubState=" + sub + "\nNextElapseUSecMonotonic=" +
			strconv.Itoa(int(h.at/time.Second)) + "s\n"), nil
	case line == "reset-failed "+AdoptScratchService:
		return nil, errors.New("not failed")
	}
	return nil, errors.New("unit not loaded: " + line)
}

// nothingLeft is what every end of a run must leave: no scratch, no unit of it, no script and no half-unpacked tree. The three units
// of the run stay once step 6 wrote them, and nothing enables or starts one.
func (h *prepRig) nothingLeft(t *testing.T, what string) {
	t.Helper()
	if h.scratchThere() || h.tenantData || h.active || h.enabled || h.retrying {
		t.Errorf("%s: scratch dir %v, container %v, volume %v, timer %v, enabled %v, a try waiting %v", what, h.runDir, h.container, h.volume,
			h.active, h.enabled, h.retrying)
	}
	units, err := filepath.Glob(filepath.Join(h.penv.Guard.SystemdDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		if n := filepath.Base(u); n != AdoptJobUnit && n != AdoptBackUnit && n != AdoptDeadlineUnit {
			t.Errorf("%s: left the unit %s", what, n)
		}
	}
	for _, c := range h.log {
		if (strings.HasPrefix(c, "systemctl enable") || strings.HasPrefix(c, "systemctl start") || strings.HasPrefix(c, "systemctl restart")) &&
			(strings.Contains(c, AdoptJobUnit) || strings.Contains(c, AdoptBackUnit) || strings.Contains(c, AdoptDeadlineUnit)) {
			t.Errorf("%s: prepare did %q", what, c)
		}
	}
	for _, pattern := range []string{
		filepath.Join(h.penv.Guard.Work, "*.sh"),
		filepath.Join(h.penv.Guard.Work, ".*"),
		filepath.Join(h.env.Paths.Opt, "releases", ".unpack-*"),
	} {
		if m, err := filepath.Glob(pattern); err != nil || len(m) != 0 {
			t.Errorf("%s: left %v (%v)", what, m, err)
		}
	}
}

// prepared checks what a run that succeeded leaves.
func (h *prepRig) prepared(t *testing.T, what string, r *AdoptPrepareReport) {
	t.Helper()
	if len(r.Refused) != 0 || r.Prepared == nil {
		t.Fatalf("%s: refused %+v", what, r.Refused)
	}
	h.nothingLeft(t, what)
	got, err := ReadAdoptPrepared(h.penv.Guard.Work, h.now)
	if err != nil || got.Release != "26.12.1" || got.ArchiveSHA256 != r.ArchiveSHA256 || got.MigrateSeconds != int(h.migrateTook.Seconds()) ||
		len(got.SchemaSHA256) != 64 {
		t.Errorf("%s: prepared.json %+v, %v", what, got, err)
	}
	if h.images["ctrlz/panel:26.12.1"] != "sha256:"+adoptPanelImage || h.images["ctrlz/postgres:26.12.1"] != "sha256:"+adoptPGImage {
		t.Errorf("%s: images %v", what, h.images)
	}
	if !slices.Equal(h.kept, adoptServices()) {
		t.Errorf("%s: tagged %v", what, h.kept)
	}
	// Step 6: the copy of the tool that the units run is the release's own, and the units name it.
	tool, err := os.ReadFile(h.penv.Guard.Tool())
	if err != nil || string(tool) != adoptTool {
		t.Errorf("%s: the copy of the tool %q, %v", what, tool, err)
	}
	back, err := os.ReadFile(filepath.Join(h.penv.Guard.SystemdDir, AdoptBackUnit))
	if err != nil || string(back) != RenderAdoptBack(h.penv.Guard.Tool()) {
		t.Errorf("%s: the unit of the way back: %v", what, err)
	}
	conf, err := os.ReadFile(filepath.Join(h.penv.Guard.Work, "new", "firewall.conf"))
	if err != nil || string(conf) != r.HostFile {
		t.Errorf("%s: new/firewall.conf %v:\n%s", what, err, conf)
	}
	if _, err := os.Stat(filepath.Join(h.env.Paths.Opt, "releases", "26.12.1", "release.json")); err != nil {
		t.Errorf("%s: the release is not unpacked: %v", what, err)
	}
	if _, err := os.Lstat(filepath.Join(h.env.Paths.Opt, "current")); err == nil {
		t.Errorf("%s: current was linked", what)
	}
}

// A run that succeeds, the files it leaves and how long they count. Mutations: linking current, not loading an image, leaving the
// scratch or its units behind, or taking a rehearsal of yesterday.
func TestAdoptPrepareProvesTheNight(t *testing.T) {
	h := newPrepRig(t)
	r := h.prepare("")
	h.prepared(t, "first run", r)
	if !strings.Contains(r.Netplan, "eth0") {
		t.Errorf("no netplan override: %q", r.Netplan)
	}
	if _, err := ReadAdoptPrepared(h.penv.Guard.Work, h.now.Add(6*time.Hour)); err != nil {
		t.Errorf("six hours old: %v", err)
	}
	for _, at := range []time.Time{h.now.Add(6*time.Hour + time.Second), h.now.Add(-time.Hour)} {
		if _, err := ReadAdoptPrepared(h.penv.Guard.Work, at); !errors.Is(err, ErrAdoptNotPrepared) {
			t.Errorf("read at %s: %v", at, err)
		}
	}
	// The order that matters: the empty database is migrated and gone before the live one is copied, and only the copy is repaired.
	var verbs []string
	for _, c := range h.log {
		if v, ok := strings.CutPrefix(c, "script scratch-"); ok {
			verbs = append(verbs, strings.Fields(v)[0])
		}
	}
	want := []string{"remove", "make", "env", "db", "migrate", "dump", "roles", "db-remove", "db", "load", "counts", "repair", "migrate",
		"counts", "dump", "roles", "remove"}
	if !slices.Equal(verbs, want) {
		t.Errorf("verbs %v, want %v", verbs, want)
	}
}

// A second prepare starts over and ends the same way; the images that are loaded are left. Mutation: an unpack or a load that fails
// over what the first run left.
func TestAdoptPrepareASecondTime(t *testing.T) {
	h := newPrepRig(t)
	h.prepared(t, "first", h.prepare(""))
	h.log, h.ticks = nil, 0
	h.now = h.now.Add(24 * time.Hour)
	// A node's heartbeat and the time client list are those of the rig still: only the clock of the rehearsal moved.
	r := h.prepare("")
	h.prepared(t, "second", r)
	for _, c := range h.log {
		if strings.HasPrefix(c, "script load ") {
			t.Errorf("a loaded image was loaded again: %s", c)
		}
	}
}

// F17: prepare killed at each outside call. At that moment a scratch exists only under an armed timer (RunStdin asks at every call),
// no proof of a rehearsal stands once anything was changed, and the next run removes what is left and succeeds. Mutations: arming the
// timer after the scratch is made, disarming before the scratch is removed, writing prepared.json before the last step, or keeping the
// prepared.json of an earlier run.
func TestAdoptPrepareKilledAtEachCallAndRunAgain(t *testing.T) {
	probe := newPrepRig(t)
	probe.prepared(t, "probe", probe.prepare(""))
	total := probe.ticks
	if total < 35 {
		t.Fatalf("only %d outside calls in a run", total)
	}
	for kill := 1; kill <= total; kill++ {
		h := newPrepRig(t)
		old := filepath.Join(h.penv.Guard.Work, adoptPreparedFile)
		writeAt(t, old, "{}")
		h.killAt = kill
		func() {
			defer func() {
				if r := recover(); r != nil && r != errKilled {
					panic(r)
				}
			}()
			h.prepare("")
		}()
		where := "kill at call " + strconv.Itoa(kill) + " (" + h.log[len(h.log)-1] + ")"
		changed := slices.ContainsFunc(h.log, func(c string) bool {
			return strings.HasPrefix(c, "script image-id ") || strings.HasPrefix(c, "script load ")
		})
		if b, err := os.ReadFile(old); changed && err == nil {
			t.Errorf("%s: prepared.json stands after a change: %s", where, b)
		}
		if h.tenantData && (!h.active || h.at-h.up <= 0) {
			t.Errorf("%s: a copy of the database with no timer ahead", where)
		}
		h.killAt, h.log, h.ticks = 0, nil, 0
		h.prepared(t, where+", the next run", h.prepare(""))
		if t.Failed() {
			t.FailNow()
		}
	}
}

// keptReleases are the names under releases/ that a rollback could take.
func (h *prepRig) keptReleases(t *testing.T) []string {
	t.Helper()
	kept, err := ReleaseTree{Opt: h.env.Paths.Opt}.Kept()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, k := range kept {
		names = append(names, k.Name)
	}
	return names
}

// release turns the rig's archive into one of another version.
func (h *prepRig) release(t *testing.T, version string) {
	t.Helper()
	h.files["release.json"] = releaseJSON(version)
	h.files["deploy/compose/release.yml"] = "services:\n  postgres:\n    image: ctrlz/postgres:" + version + "\n  migrate:\n    image: ctrlz/panel:" + version + "\n"
	h.files["images/panel.tar"] = imageArchive(t, "ctrlz/panel:"+version, adoptPanelImage)
	h.files["images/postgres.tar"] = imageArchive(t, "ctrlz/postgres:"+version, adoptPGImage)
	h.archive = h.kit.panelArchive(t, h.files)
}

// Before the conversion no release is in use, so `ctrlz rollback` after it would take any other one under releases/ for the release
// that ran before: a refused one, and one that was prepared and never started. Mutations: not unstaging on a refusal, unstaging only
// what this run itself unpacked, or keeping the releases of earlier runs.
func TestAdoptPrepareLeavesNoOtherRelease(t *testing.T) {
	h := newPrepRig(t)
	h.failVerb = "scratch-migrate"
	if r := h.prepare(""); r.Prepared != nil || !slices.Equal(words(&r.AdoptReport), []string{AdoptRehearsalFailed}) {
		t.Fatalf("%+v", r.Refused)
	}
	if got := h.keptReleases(t); len(got) != 0 {
		t.Errorf("a refused release stays: %v", got)
	}

	h.failVerb = ""
	h.prepared(t, "26.12.1", h.prepare(""))
	// The same file, refused this time: the tree an earlier run put there goes too.
	h.failVerb = "keep-images"
	h.prepare("")
	if got := h.keptReleases(t); len(got) != 0 {
		t.Errorf("a release refused on a second run stays: %v", got)
	}

	h.failVerb = ""
	h.prepared(t, "26.12.1 again", h.prepare(""))
	h.release(t, "26.12.2")
	r := h.prepare("")
	if len(r.Refused) != 0 || r.Prepared == nil {
		t.Fatalf("26.12.2: %+v", r.Refused)
	}
	if got := h.keptReleases(t); !slices.Equal(got, []string{"26.12.2"}) {
		t.Errorf("kept %v, want 26.12.2 alone", got)
	}
}

// A removal that failed waits for its next try. The next prepare ends that wait, or the try would take the new scratch away in the
// middle of the rehearsal. Mutation: disarming without a `stop` of the service.
func TestAdoptPrepareEndsAWaitingRemoval(t *testing.T) {
	h := newPrepRig(t)
	writeAt(t, filepath.Join(h.penv.Guard.SystemdDir, AdoptScratchTimer), renderAdoptScratchTimer(time.Hour))
	writeAt(t, filepath.Join(h.penv.Guard.SystemdDir, AdoptScratchService), renderAdoptScratchService("x"))
	h.enabled, h.retrying = true, true
	h.prepared(t, "over a waiting removal", h.prepare(""))
}

// Every word of `prepare` once, each with nothing of the rehearsal left and no prepared.json. Mutations: dropping the judgement the
// case is for.
func TestAdoptPrepareRefuses(t *testing.T) {
	policy := adoptDumpSchema + "CREATE POLICY open ON ctrlz.users USING (true);\n"
	held := strings.Replace(adoptDumpSchema, "GRANT SELECT,INSERT ON", "GRANT SELECT ON", 1)
	cases := []struct {
		word, name, detail string
		break_             func(t *testing.T, h *prepRig)
	}{
		{AdoptScratchLeft, "a scratch that can not be removed", "was not removed", func(_ *testing.T, h *prepRig) { h.failVerb = "scratch-remove" }},
		{AdoptScratchUnarmed, "a timer that does not wait", "nothing was made", func(_ *testing.T, h *prepRig) { h.timerDead = true }},
		{AdoptReleaseTaken, "another build of the version is kept", "26.12.1", func(t *testing.T, h *prepRig) {
			h.prepared(t, "the first build", h.prepare(""))
			h.log = nil
			h.archive = h.kit.releaseArchiveAt(t, h.files, installNow.Add(-time.Hour), 1)
		}},
		{AdoptUnpackFailed, "releases is a file", "releases", func(t *testing.T, h *prepRig) {
			writeAt(t, filepath.Join(h.env.Paths.Opt, "releases"), "x")
		}},
		{AdoptImagesFailed, "an archive with a tag of the old panel", "ctrlz/panel:dev", func(t *testing.T, h *prepRig) {
			h.files["images/panel.tar"] = imageArchive(t, "ctrlz/panel:dev", adoptPanelImage)
			h.archive = h.kit.panelArchive(t, h.files)
		}},
		{AdoptImagesFailed, "a tag held with another image", "another image", func(_ *testing.T, h *prepRig) {
			h.images["ctrlz/panel:26.12.1"] = "sha256:" + strings.Repeat("9", 64)
		}},
		{AdoptImagesFailed, "a running image not tagged", "not tagged", func(_ *testing.T, h *prepRig) { h.failVerb = "keep-images" }},
		{AdoptRehearsalFailed, "a migration that fails", "at 0107_x.sql; D82", func(_ *testing.T, h *prepRig) {
			h.failVerb, h.failText = "scratch-migrate", "failed-migration 0107_x.sql\nd82-tenant 00000000-0000-7000-8000-0000000a0001\n"
		}},
		{AdoptRehearsalFailed, "a database that is not copied", "was not copied", func(_ *testing.T, h *prepRig) { h.failVerb = "scratch-load" }},
		{AdoptRehearsalFailed, "a dump that says nothing", "not one of a Ctrl Z database", func(_ *testing.T, h *prepRig) { h.liveSchema = "" }},
		{AdoptRehearsalSlow, "121 seconds", "121 s", func(_ *testing.T, h *prepRig) { h.migrateTook = 121 * time.Second }},
		{AdoptCounts, "a migration that drops a session", "sessions from 2 to 1", func(_ *testing.T, h *prepRig) { h.after = "2|2|2|2|2|1|2|2\n" }},
		{AdoptSchemaDrift, "a planted policy", "CREATE POLICY open", func(_ *testing.T, h *prepRig) { h.liveSchema = policy }},
		{AdoptDriftUnaccepted, "the hold, not accepted", "--accept-drift", func(_ *testing.T, h *prepRig) { h.liveSchema = held }},
		{AdoptWriteFailed, "a prepared.json that can not be removed", "was not removed", func(t *testing.T, h *prepRig) {
			writeAt(t, filepath.Join(h.penv.Guard.Work, adoptPreparedFile, "x"), "x")
		}},
		{AdoptDryRunFailed, "units that systemd does not take", "the units of the way back", func(_ *testing.T, h *prepRig) { h.failVerb = "verify-units" }},
		{AdoptDryRunFailed, "an image of the old panel that is gone", "the image of the old worker", func(_ *testing.T, h *prepRig) {
			h.dropImage = "ctrlz/worker" + adoptOldTag
		}},
		{AdoptDryRunFailed, "no settings of the old panel", "of the old panel is not there", func(t *testing.T, h *prepRig) {
			// The check before reads .env, so it goes only after the rehearsal.
			h.afterRehearsal = func() {
				if err := os.Remove(filepath.Join(h.env.Paths.Opt, "deploy", "compose", ".env")); err != nil {
					t.Fatal(err)
				}
			}
		}},
	}
	tested := map[string]bool{}
	for _, c := range cases {
		tested[c.word] = true
		t.Run(c.word+"/"+c.name, func(t *testing.T) {
			h := newPrepRig(t)
			c.break_(t, h)
			r := h.prepare("")
			var got []string
			detail := ""
			for _, x := range r.Refused {
				if x.Word == c.word {
					detail += x.Detail
				}
				if !slices.Contains(got, x.Word) {
					got = append(got, x.Word)
				}
			}
			if !slices.Equal(got, []string{c.word}) || !strings.Contains(detail, c.detail) {
				t.Fatalf("refused %+v, want %s with %q", r.Refused, c.word, c.detail)
			}
			if r.Prepared != nil {
				t.Error("a refused run is prepared")
			}
			if _, err := ReadAdoptPrepared(h.penv.Guard.Work, h.now); !errors.Is(err, ErrAdoptNotPrepared) {
				t.Errorf("prepared.json after a refusal: %v", err)
			}
			if c.word != AdoptScratchLeft && c.word != AdoptUnpackFailed {
				h.nothingLeft(t, c.name)
			}
		})
	}
	src, err := os.ReadFile("adoptprepare.go")
	if err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile(`(?m)^\tAdopt[A-Za-z]+\s+= "([a-z0-9_]+)"$`).FindAllStringSubmatch(string(src), -1)
	if len(all) != 12 {
		t.Fatalf("%d words were found in adoptprepare.go", len(all))
	}
	for _, m := range all {
		if !tested[m[1]] {
			t.Errorf("no case refuses with %s", m[1])
		}
	}
}

// The hold of D109: the list is printed with its hash, and only that hash lets it through, into prepared.json. The window copies that
// list into adopt.json, so the writer of that file has to take it. Mutations: taking any value of --accept-drift; a control character
// between the fields of a line.
func TestAdoptPrepareAcceptsOnlyTheListItPrinted(t *testing.T) {
	h := newPrepRig(t)
	h.liveSchema = strings.Replace(adoptDumpSchema, "GRANT SELECT,INSERT ON", "GRANT SELECT ON", 1)
	first := h.prepare(strings.Repeat("0", 64))
	if first.Prepared != nil || len(first.Drift) != 1 || first.Drift[0] != "ctrlz_admin | TABLE ctrlz.bundle_requests |  | INSERT" || len(first.DriftSHA256) != 64 {
		t.Fatalf("%+v %v %q", first.Refused, first.Drift, first.DriftSHA256)
	}
	r := h.prepare(first.DriftSHA256)
	h.prepared(t, "accepted", r)
	if r.Prepared.DriftSHA256 != first.DriftSHA256 || !slices.Equal(r.Prepared.Drift, first.Drift) {
		t.Errorf("prepared %+v", r.Prepared)
	}
	run := newAdoptRun("r1")
	run.Drift = r.Prepared.Drift
	if err := adoptTestStore(t).Begin(context.Background(), run, false); err != nil {
		t.Errorf("adopt.json does not take the accepted drift: %v", err)
	}
}

// A refused check changes nothing: no release, no image, and the proof of an earlier run stays. Mutation: going on to the steps.
func TestAdoptPrepareOverARefusedCheck(t *testing.T) {
	h := newPrepRig(t)
	h.prepared(t, "first", h.prepare(""))
	h.log = nil
	h.free = 1 << 30
	r := h.prepare("")
	if len(r.Refused) != 1 || r.Refused[0].Word != AdoptDisk || r.Prepared != nil {
		t.Fatalf("refused %+v", r.Refused)
	}
	for _, c := range h.log {
		if strings.HasPrefix(c, "script load") || strings.HasPrefix(c, "script keep-images") || strings.HasPrefix(c, "script scratch-make") {
			t.Errorf("a step ran over a refused check: %s", c)
		}
	}
	if _, err := ReadAdoptPrepared(h.penv.Guard.Work, h.now); err != nil {
		t.Errorf("the earlier proof is gone: %v", err)
	}
}

// What an earlier run left is removed first, also on a host that is adopted by now, and a run that went back is named. Mutation: not
// beginning with the removal.
func TestAdoptPrepareBeginsWithWhatIsLeft(t *testing.T) {
	h := newPrepRig(t)
	writeAt(t, filepath.Join(h.penv.Guard.SystemdDir, AdoptScratchTimer), renderAdoptScratchTimer(time.Hour))
	writeAt(t, filepath.Join(h.penv.Guard.SystemdDir, AdoptScratchService), renderAdoptScratchService("x"))
	writeAt(t, h.penv.Guard.scratchScript(), "x")
	h.runDir, h.container, h.volume, h.enabled, h.active = true, true, true, true, true
	writeAt(t, filepath.Join(h.env.Paths.Opt, "current", "x"), "x")
	writeAt(t, filepath.Join(h.env.Paths.Ops, "adopt.json"),
		`{"run":"r","release":"26.12.1","started_at":"2026-12-04T01:00:00Z","result":"adopted","finished_at":"2026-12-04T01:10:00Z"}`)
	r := h.prepare("")
	if !r.Adopted || len(r.Refused) != 0 {
		t.Fatalf("%+v", r)
	}
	h.nothingLeft(t, "adopted")
	if slices.Contains(h.log, "script stack") {
		t.Errorf("an adopted host was asked about: %v", h.log)
	}

	back := newPrepRig(t)
	writeAt(t, filepath.Join(back.env.Paths.Ops, "adopt.json"),
		`{"run":"r","release":"26.12.1","started_at":"2026-12-04T01:00:00Z","result":"reverted","code":"apps_unhealthy","finished_at":"2026-12-04T01:10:00Z"}`)
	rb := back.prepare("")
	back.prepared(t, "after a way back", rb)
	if !strings.Contains(strings.Join(rb.Notes, "\n"), "went back, with the code apps_unhealthy") {
		t.Errorf("notes %q", rb.Notes)
	}
}

// The scratch database gets the settings the release's database service gets on this host. Mutation: taking the defaults of vars.sh
// or of the Compose file over a value of .env gives the copy other role limits than the window's.
func TestAdoptScratchEnv(t *testing.T) {
	dir := t.TempDir()
	writeAt(t, filepath.Join(dir, "deploy", "compose", "docker-compose.yml"), repoText(t, "deploy/compose/docker-compose.yml"))
	got, err := adoptScratchEnv(dir, map[string]string{"CTRLZ_PG_CONN_TENANT": "31", "CTRLZ_PG_LOCK_TIMEOUT": "", "D82_ACK_TENANTS": "a,b"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CTRLZ_DB_NAME=ctrlz\n", "CTRLZ_PG_CONN_TENANT=31\n", "CTRLZ_PG_CONN_MIGRATOR=3\n", "CTRLZ_PG_LOCK_TIMEOUT=5s\n",
		"D82_ACK_TENANTS=a,b\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	// The script leaves out a line of another shape, so every setting must have the shape it takes.
	shape := regexp.MustCompile(`^(CTRLZ_(DB_NAME|PG_[A-Z_]+)=[0-9A-Za-z.]*|D82_ACK_TENANTS=[0-9a-f, -]*|D82_ACK_TENANTS=a,b)$`)
	for _, line := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
		if !shape.MatchString(line) {
			t.Errorf("the script would drop %q", line)
		}
	}
	if strings.Contains(got, "POSTGRES_") {
		t.Errorf("a setting of the image came along:\n%s", got)
	}
}

// The units of the scratch. Mutations: a span from the timer's start (OnActiveSec) starts over at a daemon-reload; a service that is
// not wanted at boot leaves the copy after a reboot.
func TestAdoptScratchUnits(t *testing.T) {
	timer := renderAdoptScratchTimer(6200 * time.Second)
	if !strings.Contains(timer, "\nOnBootSec=6200s\n") || strings.Contains(timer, "OnActiveSec") {
		t.Errorf("timer:\n%s", timer)
	}
	service := renderAdoptScratchService("/var/lib/ctrlz-host/adopt/host-adopt.sh")
	for _, want := range []string{"ExecStart=/bin/sh /var/lib/ctrlz-host/adopt/host-adopt.sh scratch-remove\n", "WantedBy=multi-user.target\n",
		"Restart=on-failure\n", "After=docker.service\n"} {
		if !strings.Contains(service, want) {
			t.Errorf("no %q in:\n%s", want, service)
		}
	}
}
