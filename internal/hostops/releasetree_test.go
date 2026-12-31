package hostops

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// releaseArchiveAt is panelArchive with the clock and the min_version of the build chosen, so a test can keep two releases with
// different manifest versions side by side.
func (k *installKit) releaseArchiveAt(t *testing.T, files map[string]string, created time.Time, minVersion uint64) string {
	t.Helper()
	return k.kindArchiveAt(t, signv1.Kind_KIND_PANEL, files, created, minVersion)
}

// kindArchiveAt is the same for any kind of signed bundle.
func (k *installKit) kindArchiveAt(t *testing.T, kind signv1.Kind, files map[string]string, created time.Time, minVersion uint64) string {
	t.Helper()
	src := t.TempDir()
	for name, c := range files {
		full := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	in, err := release.CollectDir(src)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle")
	now := created.Unix()
	if _, err := release.BuildDir(out, release.Params{Kind: kind, Version: manifest.VersionNumber(now), MinVersion: minVersion,
		CreatedAt: now, ExpiresAt: release.ExpiryFor(kind, now), Tag: "t"}, in); err != nil {
		t.Fatal(err)
	}
	ub, err := os.ReadFile(release.UnsignedPath(out))
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(ub, env); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1} {
		pub := k.signers[i].Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(pub),
			Sig: ed25519.Sign(k.signers[i], manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	sb, err := protojson.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, release.ManifestFile), sb, 0o644); err != nil {
		t.Fatal(err)
	}
	arch := filepath.Join(t.TempDir(), "panel.ctrlz")
	if _, err := release.Pack(release.PackOptions{Dir: out, RootPath: k.rootPath, Out: arch, Now: now}); err != nil {
		t.Fatal(err)
	}
	return arch
}

// imageTar is a `docker save` archive of one tag whose config digest is id.
func imageTar(t *testing.T, tag, id string) string {
	t.Helper()
	ms, _ := json.Marshal([]map[string]any{{"Config": id + ".json", "RepoTags": []string{tag}}})
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(ms)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(ms); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// treeKit holds a release tree with two kept releases, 26.11.0 in use and 26.12.0 staged, the way an upgrade leaves it.
type treeKit struct {
	k     *installKit
	tree  ReleaseTree
	root  *signv1.Root
	now   int64
	tarOf string
}

const imageID = "aaaa1111"

func newTreeKit(t *testing.T) *treeKit {
	t.Helper()
	k := newInstallKit(t)
	root, err := trust.DecodeRoot(k.rootBytes)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	tk := &treeKit{k: k, root: root, now: installNow.Unix(), tree: ReleaseTree{
		Opt: filepath.Join(d, "opt"), Trust: filepath.Join(d, "trust"),
		// The files of the test are the test user's, and a Windows file has no mode that means anything; rootOwned has its own test.
		Trusted: func(os.FileInfo) bool { return true },
		// The kit builds trees that are not signed against a root of this host unless a test sets Root.
		NoSignature: true,
	}}
	if runtime.GOOS == "windows" {
		// Windows cannot rename over a link; the move is a remove and a link, which is all a test of the order of steps needs.
		tk.tree.SetLink = func(link, target string) error {
			_ = os.Remove(link)
			return os.Symlink(target, link)
		}
	}
	if err := os.MkdirAll(tk.tree.Trust, 0o755); err != nil {
		t.Fatal(err)
	}
	tk.tarOf = imageTar(t, "ctrlz/panel:test", imageID)
	return tk
}

func (tk *treeKit) files(ver string) map[string]string {
	f := releaseFiles(ver)
	f["images/panel.tar"] = tk.tarOf
	return f
}

// stage builds release ver from a build made `ago` before the test clock, with the given min_version, and stages it.
func (tk *treeKit) stage(t *testing.T, ver string, ago time.Duration, minVersion, highest uint64) KeptRelease {
	t.Helper()
	arch := tk.k.releaseArchiveAt(t, tk.files(ver), installNow.Add(-ago), minVersion)
	kr, err := tk.tree.Stage(arch, tk.root, tk.now, highest)
	if err != nil {
		t.Fatalf("staging %s: %v", ver, err)
	}
	return kr
}

type imageComposer struct {
	held  bool
	calls []string
}

func (c *imageComposer) Do(_ context.Context, verb string, args ...string) ([]byte, error) {
	c.calls = append(c.calls, verb)
	if verb == "image-id" && c.held {
		return []byte("sha256:" + imageID + "\n"), nil
	}
	return nil, nil
}

func linkName(t *testing.T, tr ReleaseTree) string {
	t.Helper()
	n, err := tr.Current()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The switch of step 4 of a restore (p7-admin-ops 9.6, 10.9 item 4 of C3). Each refusal leaves the link, the trust directory and the
// images as they were; the success moves the link and versions.json and loads the images that are missing.
func TestSwitchReleaseForRestore(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	if err := tk.tree.Switch("26.11.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.11.0"; v.Node = 9 }); err != nil {
		t.Fatal(err)
	}
	newer := tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	ctx := context.Background()
	req := func(rel, base string, c Composer) RestoreSwitch {
		return RestoreSwitch{Tree: tk.tree, Release: rel, BaseRelease: base, Compose: c, Out: &bytes.Buffer{}}
	}
	unchanged := func(t *testing.T, what string, comp *imageComposer) {
		t.Helper()
		if got := linkName(t, tk.tree); got != "26.11.0" {
			t.Errorf("%s: the link names %q, want 26.11.0", what, got)
		}
		if v, _ := trust.ReadVersions(tk.tree.Trust); v.Panel != "26.11.0" || v.Node != 9 {
			t.Errorf("%s: versions.json changed to %+v", what, v)
		}
		for _, c := range comp.calls {
			if c == "load" {
				t.Errorf("%s: an image was loaded", what)
			}
		}
	}

	t.Run("not kept", func(t *testing.T) {
		comp := &imageComposer{}
		if err := SwitchReleaseForRestore(ctx, req("26.13.0", "", comp)); !errors.Is(err, ErrReleaseNotKept) {
			t.Fatalf("a release that is not kept: %v", err)
		}
		if err := SwitchReleaseForRestore(ctx, req("../26.12.0", "", comp)); !errors.Is(err, ErrReleaseNotKept) {
			t.Fatalf("a name that is a path: %v", err)
		}
		unchanged(t, "not kept", comp)
	})

	t.Run("files that do not match the manifest", func(t *testing.T) {
		// Mutation: dropping VerifyKept from SwitchReleaseForRestore lets this release in.
		target := filepath.Join(newer.Dir, "host", "ctrlz-host")
		orig, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		defer os.WriteFile(target, orig, 0o644)
		if err := os.WriteFile(target, []byte("tampered"), 0o644); err != nil {
			t.Fatal(err)
		}
		comp := &imageComposer{}
		if err := SwitchReleaseForRestore(ctx, req("26.12.0", "", comp)); !errors.Is(err, ErrReleaseNotKept) {
			t.Fatalf("a changed file: %v", err)
		}
		unchanged(t, "tampered", comp)
		extra := filepath.Join(newer.Dir, "host", "extra.sh")
		if err := os.WriteFile(extra, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(extra)
		if err := os.WriteFile(target, orig, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := SwitchReleaseForRestore(ctx, req("26.12.0", "", comp)); !errors.Is(err, ErrReleaseNotKept) {
			t.Fatalf("a file the manifest does not list: %v", err)
		}
		unchanged(t, "extra file", comp)
	})

	t.Run("an unknown base release", func(t *testing.T) {
		// C3-R2-8. Mutation: treating an empty BaseRelease as "no check" lets a restore run older code on newer data unasked.
		comp := &imageComposer{}
		if err := SwitchReleaseForRestore(ctx, req("26.12.0", "", comp)); !errors.Is(err, ErrBaseReleaseUnknown) {
			t.Fatalf("an empty base release: %v", err)
		}
		unchanged(t, "unknown base", comp)
	})

	t.Run("older than the base", func(t *testing.T) {
		// Mutation: comparing the two names as strings (26.12.0 sorts below 26.9.0) refuses the second call or lets the first in.
		comp := &imageComposer{}
		if err := SwitchReleaseForRestore(ctx, req("26.12.0", "26.12.1", comp)); !errors.Is(err, ErrReleaseOlderThanBase) {
			t.Fatalf("a base from a newer release: %v", err)
		}
		if err := SwitchReleaseForRestore(ctx, req("26.12.0", "bad", comp)); err == nil {
			t.Fatal("a base release that is not a release name was accepted")
		}
		unchanged(t, "older than base", comp)
	})

	t.Run("below the minimum of the release in use", func(t *testing.T) {
		// 26.13.0 is in use here with a min_version above 26.12.0's version: a way back to 26.12.0 is closed.
		dir := t.TempDir()
		tk2 := &treeKit{k: tk.k, root: tk.root, now: tk.now, tarOf: tk.tarOf, tree: ReleaseTree{Opt: filepath.Join(dir, "opt"), Trust: filepath.Join(dir, "trust"), Trusted: tk.tree.Trusted, SetLink: tk.tree.SetLink, NoSignature: true}}
		if err := os.MkdirAll(tk2.tree.Trust, 0o755); err != nil {
			t.Fatal(err)
		}
		low := tk2.stage(t, "26.12.0", 2*time.Hour, 1, 0)
		high := tk2.stage(t, "26.13.0", 1*time.Hour, low.Manifest.Version+1, low.Manifest.Version)
		if err := tk2.tree.Switch("26.13.0"); err != nil {
			t.Fatal(err)
		}
		if high.Manifest.MinVersion <= low.Manifest.Version {
			t.Fatal("the fixture does not set min_version above the older release")
		}
		comp := &imageComposer{}
		err := SwitchReleaseForRestore(ctx, RestoreSwitch{Tree: tk2.tree, Release: "26.12.0", BaseRelease: "26.12.0", Compose: comp, Out: &bytes.Buffer{}})
		if !errors.Is(err, manifest.ErrBelowMinVersion) {
			t.Fatalf("below min_version: %v", err)
		}
		if got := linkName(t, tk2.tree); got != "26.13.0" {
			t.Errorf("the link moved to %q", got)
		}
	})

	t.Run("the switch", func(t *testing.T) {
		comp := &imageComposer{}
		out := &bytes.Buffer{}
		in := req("26.12.0", "26.9.0", comp)
		in.Out = out
		if err := SwitchReleaseForRestore(ctx, in); err != nil {
			t.Fatal(err)
		}
		if got := linkName(t, tk.tree); got != "26.12.0" {
			t.Errorf("the link names %q", got)
		}
		// Mutation: writing the node version of N (7) over the higher one on disk (9) lowers it.
		v, err := trust.ReadVersions(tk.tree.Trust)
		if err != nil || v.Panel != "26.12.0" || v.Node != 9 {
			t.Errorf("versions.json = %+v, %v; want panel 26.12.0 and node 9", v, err)
		}
		if strings.Join(comp.calls, " ") != "image-id load" {
			t.Errorf("composer calls %v, want image-id then load", comp.calls)
		}
		if !strings.Contains(out.String(), "26.12.0") {
			t.Errorf("the switch said %q", out.String())
		}
		// A repeat of the call, with the image held now, is success and loads nothing.
		held := &imageComposer{held: true}
		if err := SwitchReleaseForRestore(ctx, req("26.12.0", "26.9.0", held)); err != nil {
			t.Fatalf("a repeat: %v", err)
		}
		for _, c := range held.calls {
			if c == "load" {
				t.Error("a held image was loaded again")
			}
		}
	})

	t.Run("a tag held with another image", func(t *testing.T) {
		comp := &otherImageComposer{}
		dir := t.TempDir()
		tk3 := &treeKit{k: tk.k, root: tk.root, now: tk.now, tarOf: tk.tarOf, tree: ReleaseTree{Opt: filepath.Join(dir, "opt"), Trust: filepath.Join(dir, "trust"), Trusted: tk.tree.Trusted, SetLink: tk.tree.SetLink, NoSignature: true}}
		if err := os.MkdirAll(tk3.tree.Trust, 0o755); err != nil {
			t.Fatal(err)
		}
		tk3.stage(t, "26.12.0", time.Hour, 1, 0)
		if err := SwitchReleaseForRestore(ctx, RestoreSwitch{Tree: tk3.tree, Release: "26.12.0", BaseRelease: "26.12.0", Compose: comp, Out: &bytes.Buffer{}}); err == nil {
			t.Fatal("a tag held with another id was replaced")
		}
		if cur, _ := tk3.tree.Current(); cur != "" {
			t.Errorf("the link was made (%q) although an image was refused", cur)
		}
	})
}

type otherImageComposer struct{}

func (otherImageComposer) Do(_ context.Context, verb string, _ ...string) ([]byte, error) {
	if verb == "image-id" {
		return []byte("sha256:ffff0000\n"), nil
	}
	return nil, nil
}

// Mutation: dropping the uid test, or the group and other write bits, from rootOwned.
func TestRootOwnedJudgesOwnerAndMode(t *testing.T) {
	for _, c := range []struct {
		uid   int
		known bool
		mode  os.FileMode
		want  bool
	}{
		{0, true, 0o644, true},
		{0, true, 0o755, true},
		{0, true, 0o664, false},
		{0, true, 0o646, false},
		{1000, true, 0o644, false},
		{0, false, 0o644, false},
	} {
		if got := rootOwned(c.uid, c.known, c.mode); got != c.want {
			t.Errorf("rootOwned(%d,%v,%v) = %v, want %v", c.uid, c.known, c.mode, got, c.want)
		}
	}
}

// Prune keeps the newest by manifest version and the one in use, and clears an unpack directory a killed run left.
// Mutation: sorting by name (9.0.0 above 26.12.0) or dropping the in-use guard removes the wrong release.
func TestPruneKeepsTheNewestAndTheOneInUse(t *testing.T) {
	tk := newTreeKit(t)
	a := tk.stage(t, "9.0.0", 4*time.Hour, 1, 0)
	b := tk.stage(t, "26.11.0", 3*time.Hour, 1, a.Manifest.Version)
	c := tk.stage(t, "26.12.0", 2*time.Hour, 1, b.Manifest.Version)
	tk.stage(t, "26.12.1", 1*time.Hour, 1, c.Manifest.Version)
	if err := tk.tree.Switch("9.0.0"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tk.tree.Opt, "releases", ".unpack-dead"), 0o755); err != nil {
		t.Fatal(err)
	}
	gone, err := tk.tree.Prune(2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(gone, " ") != "26.11.0" {
		t.Errorf("removed %v, want only 26.11.0 (9.0.0 is in use)", gone)
	}
	var names []string
	ents, _ := os.ReadDir(filepath.Join(tk.tree.Opt, "releases"))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != "26.12.0 26.12.1 9.0.0" {
		t.Errorf("releases/ holds %v", names)
	}
}

// Staging the same file twice keeps the one directory, and a kept directory whose file was changed is replaced by the signed copy.
func TestStageIsRepeatableAndRepairsADamagedCopy(t *testing.T) {
	tk := newTreeKit(t)
	arch := tk.k.releaseArchiveAt(t, tk.files("26.12.0"), installNow.Add(-time.Hour), 1)
	first, err := tk.tree.Stage(arch, tk.root, tk.now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tk.tree.Stage(arch, tk.root, tk.now, 0); err != nil {
		t.Fatalf("a second stage: %v", err)
	}
	f := filepath.Join(first.Dir, "host", "ctrlz-host")
	if err := os.WriteFile(f, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	again, err := tk.tree.Stage(arch, tk.root, tk.now, 0)
	if err != nil {
		t.Fatalf("repairing: %v", err)
	}
	if err := tk.tree.VerifyKept(again); err != nil {
		t.Errorf("the repaired copy does not verify: %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(tk.tree.Opt, "releases")); len(ents) != 1 {
		t.Errorf("releases/ holds %d entries, want 1", len(ents))
	}
}

// W22 C3 F1: the restore's version switch can record itself as a panel run, so the class row of the worker's fold follows the release the
// restore put in use. A way to an older release is a rollback row and to a newer one an upgrade row, both ok, with the manifest version of
// the release now in use; the id derives from the restore's run id so a resumed restore sends one row; a recorder that fails does not fail
// the switch; no recorder leaves the call as it was.
// C3-R4-7 and C3-SEC-W22-5: a resume of a finished switch adds no row, a call cut before versions.json repeats the first kind, and the
// kind is rollback only when the release in use was above N.
// Mutation: dropping recordSwitch leaves no row (the class row keeps the old release); a record on every resume gives two rows.
func TestSwitchReleaseForRestoreRecordsAPanelRun(t *testing.T) {
	for _, c := range []struct {
		name, use, to string
		kind          opsrec.Kind
	}{{"back", "26.12.0", "26.11.0", opsrec.KindRollback}, {"forward", "26.11.0", "26.12.0", opsrec.KindUpgrade}} {
		t.Run(c.name, func(t *testing.T) {
			tk := newTreeKit(t)
			older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
			newer := tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
			if err := tk.tree.Switch(c.use); err != nil {
				t.Fatal(err)
			}
			if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = c.use; v.Node = 9 }); err != nil {
				t.Fatal(err)
			}
			want := older
			if c.to == "26.12.0" {
				want = newer
			}
			rec := &fakeRec{}
			out := &bytes.Buffer{}
			in := RestoreSwitch{Tree: tk.tree, Release: c.to, BaseRelease: "26.9.0", Compose: &imageComposer{}, Out: out, Rec: rec, RunID: "restore-run-1",
				Now: func() time.Time { return installNow }}
			if err := SwitchReleaseForRestore(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			if err := SwitchReleaseForRestore(context.Background(), in); err != nil { // the resume
				t.Fatal(err)
			}
			// The resume of a switch that was done and recorded sends nothing: its row exists, and a second one could only disagree with it.
			if len(rec.runs) != 1 {
				t.Fatalf("rows %+v: want one row after the call and its resume", rec.runs)
			}
			r := rec.runs[0]
			if r.Kind != c.kind || r.State != opsrec.StateOK || r.Version != c.to || r.Detail["class"] != "panel" ||
				fmt.Sprint(r.Detail["manifest_version"]) != fmt.Sprint(want.Manifest.Version) || r.Detail["from"] != c.use {
				t.Errorf("row %+v, want kind %s, version %s, from %s, manifest %d", r, c.kind, c.to, c.use, want.Manifest.Version)
			}
			// C3-R4-7: the row names the releases that are kept, for GET /ops/upgrade.
			if fmt.Sprint(r.Detail["releases"]) != "26.11.0 26.12.0" {
				t.Errorf("releases %v, want the two kept", r.Detail["releases"])
			}
			// A call cut between the link and versions.json sent no row: the resume sends it, with the kind and the from of the first call.
			if err := tk.tree.Switch(c.to); err != nil {
				t.Fatal(err)
			}
			if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = c.use }); err != nil {
				t.Fatal(err)
			}
			if err := SwitchReleaseForRestore(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			if len(rec.runs) != 2 || rec.runs[1].ID != rec.runs[0].ID || rec.runs[1].Kind != c.kind || rec.runs[1].Detail["from"] != c.use {
				t.Fatalf("rows %+v: want the same id, kind and from again", rec.runs)
			}
			if err := tk.tree.Switch(c.use); err != nil {
				t.Fatal(err)
			}
			if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = c.use }); err != nil {
				t.Fatal(err)
			}
			// A recorder that is down is told and never fails the switch.
			rec.failRec = true
			if err := SwitchReleaseForRestore(context.Background(), in); err != nil || !strings.Contains(out.String(), "not sent") {
				t.Errorf("a failing recorder: %v, %q", err, out)
			}
		})
	}
}

// C3-SEC-W22R3-2: the signed floor of versions.json binds the restore switch whatever the link says. A host whose link is missing, or was
// moved to N by hand, is the damaged host the check exists for; N below the highest min_version put in use is refused and nothing moves.
// Mutation: putting the min_version test back inside `cur != "" && cur != in.Release` lets both rows through.
func TestSwitchReleaseForRestoreJudgesTheMarkWhateverTheLinkSays(t *testing.T) {
	for _, linkOn := range []string{"", "26.11.0"} {
		tk := newTreeKit(t)
		older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
		newer := tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
		if linkOn != "" {
			if err := tk.tree.Switch(linkOn); err != nil {
				t.Fatal(err)
			}
		}
		if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.12.0"; v.MinVersion = newer.Manifest.Version }); err != nil {
			t.Fatal(err)
		}
		comp := &imageComposer{}
		err := SwitchReleaseForRestore(context.Background(), RestoreSwitch{Tree: tk.tree, Release: "26.11.0", BaseRelease: "26.9.0", Compose: comp, Out: &bytes.Buffer{}})
		if !errors.Is(err, manifest.ErrBelowMinVersion) {
			t.Errorf("link on %q: %v, want the refusal of the floor", linkOn, err)
		}
		if got, _ := tk.tree.Current(); got != linkOn {
			t.Errorf("link on %q: the link now names %q", linkOn, got)
		}
		if v, _ := trust.ReadVersions(tk.tree.Trust); v.Panel != "26.12.0" {
			t.Errorf("link on %q: versions.json changed to %+v", linkOn, v)
		}
		for _, c := range comp.calls {
			if c == "load" {
				t.Errorf("link on %q: an image was loaded", linkOn)
			}
		}
	}
}

// C3-SEC-W22R3-3: a tree with no root of trust refuses a kept release instead of skipping the signature check, so a restore wired without
// Root cannot run a directory whose manifest was rewritten. With the root set the same release is taken.
// Mutation: skipping the check when Root is nil (the old zero value) lets the first call through.
func TestSwitchReleaseForRestoreNeedsARootOfTrust(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.12.0" }); err != nil {
		t.Fatal(err)
	}
	unsigned := tk.tree
	unsigned.NoSignature = false
	in := RestoreSwitch{Tree: unsigned, Release: "26.11.0", BaseRelease: "26.9.0", Compose: &imageComposer{}, Out: &bytes.Buffer{}}
	if err := SwitchReleaseForRestore(context.Background(), in); !errors.Is(err, ErrReleaseNotKept) {
		t.Fatalf("a tree with no root: %v", err)
	}
	if got, _ := tk.tree.Current(); got != "26.12.0" {
		t.Errorf("the link moved to %q", got)
	}
	signed := tk.tree
	signed.NoSignature, signed.Root = false, tk.root
	in.Tree = signed
	if err := SwitchReleaseForRestore(context.Background(), in); err != nil {
		t.Fatalf("a tree with its root: %v", err)
	}
	if got, _ := tk.tree.Current(); got != "26.11.0" {
		t.Errorf("the link names %q, want 26.11.0", got)
	}
}

// C3-W22R3-8: a restore switch that is given a recorder and no run id is refused before anything moves; every resume of it would send a
// second row. Mutation: dropping the refusal sends a row with a fresh id on each call.
func TestSwitchReleaseForRestoreRefusesARecorderWithNoRunID(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	rec := &fakeRec{}
	in := RestoreSwitch{Tree: tk.tree, Release: "26.11.0", BaseRelease: "26.9.0", Compose: &imageComposer{}, Out: &bytes.Buffer{}, Rec: rec}
	if err := SwitchReleaseForRestore(context.Background(), in); !errors.Is(err, ErrRestoreSwitchNoRunID) {
		t.Fatalf("got %v", err)
	}
	if got, _ := tk.tree.Current(); got != "26.12.0" || len(rec.runs) != 0 {
		t.Errorf("something happened: link %q, rows %d", got, len(rec.runs))
	}
}

// CheckRestoreSwitch is the refusals of SwitchReleaseForRestore with nothing changed: the restore asks it at step 1, before any service stops. It answers
// every refusal the switch has (not kept, older than the base, below the floor of versions.json, a base that names no release) and, for a release that
// would be taken, nil, and in no case moves the link, writes versions.json, loads an image or records a row. Mutation: a CheckRestoreSwitch that does not
// judge the floor lets the third row through (the restore would stop at step 4 with the data moved aside); one that switches fails the unchanged checks.
func TestCheckRestoreSwitchRefusesLikeTheSwitchAndChangesNothing(t *testing.T) {
	tk := newTreeKit(t)
	older := tk.stage(t, "26.11.0", 3*time.Hour, 1, 0)
	newer := tk.stage(t, "26.12.0", 2*time.Hour, 1, older.Manifest.Version)
	if err := tk.tree.Switch("26.12.0"); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(tk.tree.Trust, func(v *trust.Versions) { v.Panel = "26.12.0"; v.Node = 9; v.MinVersion = newer.Manifest.Version }); err != nil {
		t.Fatal(err)
	}
	comp := &imageComposer{}
	rec := &fakeRec{}
	for _, c := range []struct {
		name, rel, base string
		want            error
	}{
		{"not kept", "26.13.0", "", ErrReleaseNotKept},
		{"no base release", "26.12.0", "", ErrBaseReleaseUnknown},
		{"below the floor", "26.11.0", "26.9.0", manifest.ErrBelowMinVersion},
		{"older than the base", "26.12.0", "26.12.1", ErrReleaseOlderThanBase},
		{"taken", "26.12.0", "26.9.0", nil},
	} {
		err := CheckRestoreSwitch(RestoreSwitch{Tree: tk.tree, Release: c.rel, BaseRelease: c.base, Compose: comp, Out: &bytes.Buffer{}, Rec: rec, RunID: "run-1"})
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if got := linkName(t, tk.tree); got != "26.12.0" {
		t.Errorf("the link names %q", got)
	}
	if v, _ := trust.ReadVersions(tk.tree.Trust); v.Panel != "26.12.0" || v.Node != 9 {
		t.Errorf("versions.json changed to %+v", v)
	}
	if len(comp.calls) != 0 || len(rec.runs) != 0 {
		t.Errorf("the check loaded %v or recorded %d rows", comp.calls, len(rec.runs))
	}
}
