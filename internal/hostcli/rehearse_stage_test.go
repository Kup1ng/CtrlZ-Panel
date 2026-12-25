package hostcli

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/upgradescript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

func rootBytes(t *testing.T, version uint64) ([]byte, string) {
	t.Helper()
	var pubs []*signv1.PublicKey
	for i := 0; i < 2; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub})
	}
	far := int64(1) << 40
	r := &signv1.Root{Version: version, ExpiresAt: far, Keys: pubs, Threshold: 2, RootKeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId},
		Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pubs[0].KeyId, pubs[1].KeyId}, Threshold: 2, ExpiresAt: far}}}
	b, err := trust.EncodeRoot(r)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:])
}

// The root a rehearsal judges the release file by is the installed one or the one named by --root-file (a bare machine has none), always held to the hash the
// owner typed, and a --root-file older than the installed root is refused as at install. Mutation: reading the file named by --root-file without the hash
// check, or ignoring the version of the installed root, fails the corresponding rows.
func TestTheRootOfARehearsalIsHeldToTheHashAndNotOlderThanTheInstalledOne(t *testing.T) {
	e, _ := restoreEnv(t)
	e.TrustDir = t.TempDir()
	given := filepath.Join(t.TempDir(), "root.json")
	v3, h3 := rootBytes(t, 3)
	if err := os.WriteFile(given, v3, 0o600); err != nil {
		t.Fatal(err)
	}
	// A bare machine: no installed root, so the file must be given.
	if _, err := readRehearsalRoot(e, "", h3); err == nil || !strings.Contains(err.Error(), "--root-file") {
		t.Errorf("bare machine without --root-file: %v", err)
	}
	if r, err := readRehearsalRoot(e, given, h3); err != nil || r.Version != 3 {
		t.Errorf("bare machine with --root-file: %v", err)
	}
	if _, err := readRehearsalRoot(e, given, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "--root-hash") {
		t.Errorf("a wrong hash: %v", err)
	}
	if _, err := readRehearsalRoot(e, filepath.Join(t.TempDir(), "none.json"), h3); err == nil {
		t.Error("a missing --root-file was accepted")
	}
	// The installed root is the default.
	if err := os.WriteFile(filepath.Join(e.TrustDir, trust.RootFile), v3, 0o644); err != nil {
		t.Fatal(err)
	}
	if r, err := readRehearsalRoot(e, "", h3); err != nil || r.Version != 3 {
		t.Errorf("the installed root: %v", err)
	}
	// An older root file than the installed one judges nothing: its keys may have been retired because they leaked.
	v2, h2 := rootBytes(t, 2)
	old := filepath.Join(t.TempDir(), "old.json")
	if err := os.WriteFile(old, v2, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRehearsalRoot(e, old, h2); err == nil || !strings.Contains(err.Error(), "older") {
		t.Errorf("an older root file: %v", err)
	}
	// JR2-SEC-3: on a host that has a root, --root-file is only that root again. A self-made root with a higher version, or one with the same version and other keys, is
	// held by nothing but the hash its giver typed, so it is refused; a copy of the installed root is taken.
	// Mutation: comparing versions alone (the old check) takes the version 4 root and runs its release's scripts as root.
	v4, h4 := rootBytes(t, 4)
	forged := filepath.Join(t.TempDir(), "forged.json")
	if err := os.WriteFile(forged, v4, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRehearsalRoot(e, forged, h4); err == nil || !strings.Contains(err.Error(), "not the installed root") {
		t.Errorf("a self-made higher root on an installed host: %v", err)
	}
	v3b, h3b := rootBytes(t, 3)
	other := filepath.Join(t.TempDir(), "other3.json")
	if err := os.WriteFile(other, v3b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRehearsalRoot(e, other, h3b); err == nil || !strings.Contains(err.Error(), "not the installed root") {
		t.Errorf("a self-made root of the installed version: %v", err)
	}
	if r, err := readRehearsalRoot(e, given, h3); err != nil || r.Version != 3 {
		t.Errorf("a copy of the installed root: %v", err)
	}
}

// The stage refuses before it writes anything when the release is older than the base (9.10: "the release that the base names, or a later one") or the base
// names no release, and a file that does not stage leaves no tree under the ops directory. Mutation: dropping the older-than-base check stages a release
// that would run older code on newer data.
func TestTheStageRefusesBeforeItWritesAndLeavesNoTree(t *testing.T) {
	e, ops := restoreEnv(t)
	e.TrustDir = t.TempDir()
	b, h := rootBytes(t, 1)
	if err := os.WriteFile(filepath.Join(e.TrustDir, trust.RootFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(ops, rehearsalReleaseDir)
	for _, c := range []struct {
		tag, base string
		want      error
	}{
		{"1.1.0", "1.2.0", hostops.ErrReleaseOlderThanBase},
		{"1.2.0", "", hostops.ErrBaseReleaseUnknown},
	} {
		_, err := stageRehearsalRelease(context.Background(), e, e.Backup, RehearsalStage{File: "f", RootHash: h, Tag: c.tag, BaseRelease: c.base})
		if !errors.Is(err, c.want) {
			t.Errorf("%s over %q: %v", c.tag, c.base, err)
		}
		if _, serr := os.Lstat(tree); serr == nil {
			t.Errorf("%s over %q left a tree", c.tag, c.base)
		}
	}
	// An unreadable file passes the two judgements and fails in the unpack: the tree made for it goes again.
	if _, err := stageRehearsalRelease(context.Background(), e, e.Backup, RehearsalStage{File: filepath.Join(ops, "none.tar"), RootHash: h, Tag: "1.2.0", BaseRelease: "1.0.0"}); err == nil {
		t.Fatal("a missing file was staged")
	}
	if _, serr := os.Lstat(tree); serr == nil {
		t.Error("a failed unpack left a tree")
	}
	// What a killed rehearsal left is what `restore cleanup` removes.
	if err := os.MkdirAll(filepath.Join(tree, "releases", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil {
		t.Fatal(err)
	}
	if _, serr := os.Lstat(tree); serr == nil {
		t.Error("the tree of a killed rehearsal stayed")
	}
}

// J4: a machine with no panel has no live database and no ClickHouse, so its rig loses the live reader, takes the plan of a recovery to the end of the WAL as
// its source of facts, and runs check 7 through the rig's own ClickHouse. Mutation: leaving the live reader in a rig of a bare machine would read facts from a
// database that is not there, and keeping the old partial answer would never let such a machine give a good record.
func TestABareMachineRigWiresAllTenChecks(t *testing.T) {
	rr := &rehearse.RealRig{Live: bareLive{}, Checks: map[int]func(context.Context) (map[string]int, error){
		7: func(context.Context) (map[string]int, error) { return nil, errors.New("the live check ran") },
	}}
	tail := &restore.Plan{Timeline: 3}
	var calls []string
	ch7 := ownClickHouseCheck(
		func(context.Context) error { calls = append(calls, "start"); return nil },
		func(context.Context) error { calls = append(calls, "stop"); return nil },
		func(context.Context) (map[string]int, error) {
			calls = append(calls, "check")
			return map[string]int{"counts_5m": 7}, nil
		})
	bareMachine(rr, tail, nil, ch7)
	if rr.Live != nil || rr.Tail != tail || rr.TailErr != nil {
		t.Errorf("the sources of facts: live %v, tail %v, %v", rr.Live, rr.Tail, rr.TailErr)
	}
	f, err := rr.Check(context.Background(), 7)
	if err != nil || f["counts_5m"] != 7 || f["own_clickhouse"] != 1 || strings.Join(calls, " ") != "start check stop" {
		t.Errorf("check 7: %v %v %v", f, err, calls)
	}
	if strings.Contains(bareMachineNote, "not good") || strings.Contains(bareMachineNote, "partial") {
		t.Errorf("the note still says the record is not good: %q", bareMachineNote)
	}
	// A plan that could not be made is kept for check 5 to answer.
	rr2 := &rehearse.RealRig{}
	bareMachine(rr2, nil, errors.New("no timeline"), ch7)
	if rr2.Tail != nil || rr2.TailErr == nil {
		t.Error("the failed plan was dropped")
	}
}

type bareLive struct{}

func (bareLive) RunScript(context.Context, string) (string, error) { return "", nil }

// The rig's ClickHouse is removed whichever way check 7 ends: a failed check, a failed start (nothing to remove, the start cleans itself) and a cancelled
// context, which the stop does not inherit. A stop that fails fails a check that passed. Mutation: a stop skipped after a failed check leaves a container.
func TestOwnClickHouseCheckStopsOnEveryWayOut(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls []string
	var stopCtxErr error
	mk := func(startErr, checkErr, stopErr error) func(context.Context) (map[string]int, error) {
		return ownClickHouseCheck(
			func(context.Context) error { calls = append(calls, "start"); return startErr },
			func(c context.Context) error { calls = append(calls, "stop"); stopCtxErr = c.Err(); return stopErr },
			func(context.Context) (map[string]int, error) {
				calls = append(calls, "check")
				return map[string]int{"a": 1}, checkErr
			})
	}
	if f, err := mk(nil, errors.New("counts differ"), nil)(ctx); err == nil || f["own_clickhouse"] != 1 || strings.Join(calls, " ") != "start check stop" {
		t.Errorf("a failed check: %v %v %v", f, err, calls)
	}
	calls = nil
	if _, err := mk(errors.New("no start"), nil, nil)(ctx); err == nil || strings.Join(calls, " ") != "start" {
		t.Errorf("a failed start: %v %v", err, calls)
	}
	calls = nil
	cancel()
	if _, err := mk(nil, context.Canceled, nil)(ctx); err == nil || stopCtxErr != nil {
		t.Errorf("a cancelled run: %v, the stop's context error %v", err, stopCtxErr)
	}
	calls = nil
	if _, err := mk(nil, nil, errors.New("not removed"))(context.Background()); err == nil {
		t.Error("a stop that failed passed")
	}
}

// J4: a machine with no panel needs a release whose rig can restore into a ClickHouse of its own, and the stage asks the staged script before it loads the
// images. Mutation: no refusal lets a release built before the rig reach check 7, which then fails on a machine that has no ClickHouse.
func TestABareStageRefusesAReleaseWithoutTheClickHouseRig(t *testing.T) {
	for _, c := range []struct {
		name string
		out  string
		err  error
		ok   bool
	}{
		{"a release with the rig", "clickhouse\n", nil, true},
		{"the word among others", "other\nclickhouse\n", nil, true},
		{"an older script has no verb", "", errors.New("unknown verb"), false},
		{"another capability", "valkey\n", nil, false},
		{"a word that only contains it", "clickhouse-server\n", nil, false},
	} {
		run := &capsRunner{out: c.out, err: c.err}
		err := requireCHRig(context.Background(), run, "/stage/rel", "2.0.0")
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && (!strings.Contains(err.Error(), "2.0.0") || !strings.Contains(err.Error(), "--here")) {
			t.Errorf("%s: the refusal does not name the release or the way out: %v", c.name, err)
		}
		if len(run.calls) != 1 || strings.Join(run.calls[0], " ") != "sh "+filepath.Join("/stage/rel", "scripts", "host-rehearsal.sh")+" caps" {
			t.Errorf("%s: calls %v", c.name, run.calls)
		}
	}
}

type capsRunner struct {
	out   string
	err   error
	calls [][]string
}

func (r *capsRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	return []byte(r.out), r.err
}

func (r *capsRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// J6: a release built before the rehearsal rig has no scripts/host-rehearsal.sh, and the stage must say so before it loads the release's images into Docker.
// Mutation: dropping the check lets such a release through to the rig, which fails at its first rehearsal verb with the images already loaded.
func TestARehearsalOfAReleaseWithoutTheRigIsRefusedByName(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "host-backup.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := requireRehearsalScripts(dir, "1.0.0"); err == nil || !strings.Contains(err.Error(), "host-rehearsal.sh") || !strings.Contains(err.Error(), "1.0.0") {
		t.Fatalf("a release without host-rehearsal.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "host-rehearsal.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := requireRehearsalScripts(dir, "1.0.0"); err != nil {
		t.Fatalf("a release that has both: %v", err)
	}
	// A link is no script: it could point out of the tree.
	if err := os.Remove(filepath.Join(dir, "scripts", "host-rehearsal.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("host-backup.sh", filepath.Join(dir, "scripts", "host-rehearsal.sh")); err == nil {
		if err := requireRehearsalScripts(dir, "1.0.0"); err == nil {
			t.Error("a link was taken for the script")
		}
	}
}

// recordRunner is a Runner that keeps the programs it was asked to start, with their arguments.
type recordRunner struct{ calls [][]string }

func (r *recordRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	return nil, nil
}

func (r *recordRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// JR2-SEC-2: a rehearsal's stage loads the images of its release into the host's Docker, and the tags stay there when only the directory goes. A fixed rebuild
// of the same release name is then refused by the upgrade and by the restore's switch ("the tag is on this host with another image"). The tree goes with its tags,
// by the verb the upgrade removes its own images with, run from the release in use; a killed run leaves the list, so the next stage and `restore cleanup` remove
// them too. A machine with no installed release has no release directory to run the verb from and says which tags stay.
// Mutation: removing only the directory (the old removeStagedRelease) runs no image-rm.
func TestTheTreeOfARehearsalGoesWithTheImageTagsItLoaded(t *testing.T) {
	e, ops := restoreEnv(t)
	rr := &recordRunner{}
	e.Backup.Run = rr
	root := t.TempDir()
	e.Ops.Paths.Opt = filepath.Join(root, "opt")
	e.Ops.Paths.HostTool.StateDir = filepath.Join(root, "state")
	if err := os.MkdirAll(e.Ops.Paths.HostTool.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	e.Stdout = &out
	tree := filepath.Join(ops, rehearsalReleaseDir)
	leave := func() {
		if err := os.MkdirAll(tree, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, stagedImagesFile), []byte("ctrlz/panel:27.1.0\nctrlz/worker:27.1.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A machine with no installed release: nothing to run the verb from, the tags are named and the tree goes.
	leave()
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil {
		t.Fatal(err)
	}
	if len(rr.calls) != 0 || !strings.Contains(out.String(), "ctrlz/panel:27.1.0") {
		t.Errorf("a bare machine: calls %v, said %q", rr.calls, out.String())
	}
	if _, err := os.Lstat(tree); err == nil {
		t.Error("the tree stayed on a bare machine")
	}
	// An installed release: the verb runs from it with the tags, then the tree goes.
	if err := os.MkdirAll(filepath.Join(e.Ops.Paths.Opt, "releases", "26.11.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "26.11.0"), filepath.Join(e.Ops.Paths.Opt, "current")); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	leave()
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil {
		t.Fatal(err)
	}
	if len(rr.calls) != 1 {
		t.Fatalf("calls %v, want one image-rm (said %q)", rr.calls, out.String())
	}
	c := rr.calls[0]
	want := []string{"sh", filepath.Join(e.Ops.Paths.HostTool.StateDir, upgradescript.Name), "image-rm", filepath.Join(e.Ops.Paths.Opt, "releases", "26.11.0"), "ctrlz/panel:27.1.0", "ctrlz/worker:27.1.0"}
	if strings.Join(c, " ") != strings.Join(want, " ") {
		t.Errorf("call %v, want %v", c, want)
	}
	if _, err := os.Lstat(tree); err == nil {
		t.Error("the tree stayed")
	}
	// A tree with no list (a stage that refused before it loaded anything) runs nothing.
	rr.calls = nil
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil || len(rr.calls) != 0 {
		t.Errorf("a tree with no list: %v, calls %v", err, rr.calls)
	}
}

// JOIN-R2-2: --skip-end-test ends the end test of a restore that is open, so it is given with --resume and takes a closed reason; without --resume or with a
// reason off the list the command line is refused before anything is read.
// Mutation: dropping the --resume condition lets a fresh restore carry a skip it cannot need.
func TestSkipEndTestIsAFlagOfAResumeWithAClosedReason(t *testing.T) {
	e, _ := restoreEnv(t)
	var errb strings.Builder
	e.Stderr = &errb
	for _, args := range [][]string{{"--skip-end-test", "mistake"}, {"--resume", "--skip-end-test", "because"}} {
		if rf, code := parseRestoreFull(e, args); rf != nil || code != ExitUsage {
			t.Errorf("%v: %v, %d", args, rf, code)
		}
	}
	rf, code := parseRestoreFull(e, []string{"--resume", "--skip-end-test", "mistake"})
	if rf == nil || code != 0 || rf.skipEndTest != "mistake" || !rf.resume {
		t.Errorf("the accepted line: %+v, %d", rf, code)
	}
}

// JR3-SEC-1: the list of image tags of a rehearsal is made when it is staged and acted on later. If the rehearsed release became kept and current in between
// (the operator upgraded to it after the rehearsal was killed), its tags are what the stack runs on, and the nightly clean-up must not remove them: a third-party
// image shared with an older release carries both tags, and docker removes the tag even under a running container.
// Mutation: passing the stored list to image-rm as it is (the old code) removes ctrlz/panel:27.1.0 and ctrlz/valkey:27.1.0.
func TestTheStoredImageListIsCheckedAgainstTheKeptReleasesAtRemovalTime(t *testing.T) {
	e, ops := restoreEnv(t)
	rr := &recordRunner{}
	e.Backup.Run = rr
	root := t.TempDir()
	e.Ops.Paths.Opt = filepath.Join(root, "opt")
	e.Ops.Paths.HostTool.StateDir = filepath.Join(root, "state")
	if err := os.MkdirAll(e.Ops.Paths.HostTool.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	e.Stdout = &out
	// The release 27.1.0 is kept now and carries two of the three tags of the stored list.
	imgs := filepath.Join(e.Ops.Paths.Opt, "releases", "27.1.0", "images")
	if err := os.MkdirAll(imgs, 0o755); err != nil {
		t.Fatal(err)
	}
	ms, _ := json.Marshal([]map[string]any{{"Config": "a.json", "RepoTags": []string{"ctrlz/panel:27.1.0", "ctrlz/valkey:27.1.0"}}})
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
	if err := os.WriteFile(filepath.Join(imgs, "a.tar"), b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "27.1.0"), filepath.Join(e.Ops.Paths.Opt, "current")); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	tree := filepath.Join(ops, rehearsalReleaseDir)
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, stagedImagesFile), []byte("ctrlz/panel:27.1.0\nctrlz/valkey:27.1.0\nctrlz/stray:27.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil {
		t.Fatal(err)
	}
	if len(rr.calls) != 1 {
		t.Fatalf("calls %v, want one image-rm", rr.calls)
	}
	got := strings.Join(rr.calls[0], " ")
	if !strings.HasSuffix(got, " ctrlz/stray:27.1.0") || strings.Contains(got, "ctrlz/panel:27.1.0") || strings.Contains(got, "ctrlz/valkey:27.1.0") {
		t.Errorf("image-rm was asked for %q: only the tag that no kept release names may go", got)
	}
	// Every tag held: nothing is removed at all.
	rr.calls = nil
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, stagedImagesFile), []byte("ctrlz/panel:27.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil || len(rr.calls) != 0 {
		t.Errorf("every tag held: %v, calls %v", err, rr.calls)
	}
}

// JNS2-1: the strict read of the kept releases refuses to remove anything when one cannot be read. The tree and its list then go, so the tags that stay must be
// named to the operator and kept outside the tree for the next try. An unrelated release with an archive that does not parse is such a release.
// Mutation: dropping the pending file (or not naming the tags) leaves a tag on the host that nobody knows about.
func TestTagsThatCannotBeRemovedAreNamedAndKeptForTheNextTry(t *testing.T) {
	e, ops := restoreEnv(t)
	rr := &recordRunner{}
	e.Backup.Run = rr
	root := t.TempDir()
	e.Ops.Paths.Opt = filepath.Join(root, "opt")
	e.Ops.Paths.HostTool.StateDir = filepath.Join(root, "state")
	if err := os.MkdirAll(e.Ops.Paths.HostTool.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	e.Stdout = &out
	// releases/26.9.0 has an archive that is no tar.
	imgs := filepath.Join(e.Ops.Paths.Opt, "releases", "26.9.0", "images")
	if err := os.MkdirAll(imgs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(imgs, "a.tar"), []byte("not a tar"), 0o644); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(ops, rehearsalReleaseDir)
	if err := os.MkdirAll(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, stagedImagesFile), []byte("ctrlz/panel:27.1.0\nctrlz/worker:27.1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil {
		t.Fatal(err)
	}
	if len(rr.calls) != 0 {
		t.Errorf("image-rm ran with a kept release unreadable: %v", rr.calls)
	}
	if !strings.Contains(out.String(), "ctrlz/panel:27.1.0") || !strings.Contains(out.String(), "ctrlz/worker:27.1.0") {
		t.Errorf("the tags were not named: %q", out.String())
	}
	if _, err := os.Lstat(tree); err == nil {
		t.Error("the tree stayed")
	}
	pending := filepath.Join(ops, stagedImagesPending)
	raw, err := os.ReadFile(pending)
	if err != nil || strings.Fields(string(raw))[0] != "ctrlz/panel:27.1.0" || len(strings.Fields(string(raw))) != 2 {
		t.Fatalf("pending list: %q, %v", raw, err)
	}
	if fi, _ := os.Stat(pending); fi != nil && fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("pending list mode %v", fi.Mode())
	}
	// The damaged release is repaired: the next removal reads the pending list, removes the tags and the list goes.
	if err := os.RemoveAll(filepath.Join(e.Ops.Paths.Opt, "releases", "26.9.0", "images", "a.tar")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("releases", "26.9.0"), filepath.Join(e.Ops.Paths.Opt, "current")); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	if err := removeStagedRelease(context.Background(), e, e.Backup); err != nil {
		t.Fatal(err)
	}
	if len(rr.calls) != 1 || !strings.HasSuffix(strings.Join(rr.calls[0], " "), "ctrlz/panel:27.1.0 ctrlz/worker:27.1.0") {
		t.Errorf("the retry: %v", rr.calls)
	}
	if _, err := os.Lstat(pending); err == nil {
		t.Error("the pending list stayed after the tags went")
	}
}

// treeWatchRunner answers every verb and notes, at the time of each teardown, whether the script it was asked to run still exists: the tree must be there when the
// verb runs, and the stage that refuses later must find the old tree already dealt with.
type treeWatchRunner struct {
	verbRunner
	scriptThere []bool
}

func (w *treeWatchRunner) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[1] == "teardown" {
		_, err := os.Lstat(args[0])
		w.scriptThere = append(w.scriptThere, err == nil)
	}
	return w.verbRunner.RunStdin(ctx, in, name, args...)
}

func (w *treeWatchRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return w.RunStdin(ctx, nil, name, args...)
}

// JNS5-1: a rehearsal killed on a machine with no panel leaves a rig with the decrypted database and analytics, and the staged tree is the only script that can take it
// down. A new stage used to remove that tree before it could refuse, so a refusal (expiry, signature, an older release, an image load) left the rig with no script and no
// ctrlz-host command able to remove it. The stage now takes the rig down with the old tree's scripts first, and a rig that is still there refuses the stage with the tree
// kept. Every case here ends in a refused stage (the release file does not exist), so what the tree does is the sweep's doing. Mutations: removing the tree first runs no
// teardown by the old scripts (case 1) or runs it after they are gone (the scriptThere check); ignoring the sweep's answer drops the tree in cases 2 to 4.
func TestAStageTakesTheRigOfAKilledRehearsalDownBeforeItRemovesTheTree(t *testing.T) {
	for _, c := range []struct {
		name      string
		fail      map[string]bool
		releases  []string
		openRest  bool
		wantDown  bool // a teardown by the old tree's script
		wantTree  bool
		wantStage bool // the stage got as far as unpacking the file
	}{
		{"no tree", nil, nil, false, false, false, true},
		{"the teardown holds", nil, []string{"1.2.0"}, false, true, false, true},
		{"the teardown fails", map[string]bool{"teardown": true}, []string{"1.2.0"}, false, true, true, false},
		{"two release folders", nil, []string{"1.2.0", "1.3.0"}, false, false, true, false},
		{"a restore is open", nil, []string{"1.2.0"}, true, false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ops := restoreEnv(t)
			e.TrustDir = t.TempDir()
			b, h := rootBytes(t, 1)
			if err := os.WriteFile(filepath.Join(e.TrustDir, trust.RootFile), b, 0o644); err != nil {
				t.Fatal(err)
			}
			tree := filepath.Join(ops, rehearsalReleaseDir)
			for _, rel := range c.releases {
				dir := filepath.Join(tree, "releases", rel, "scripts")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				for _, f := range []string{"host-backup.sh", "host-rehearsal.sh"} {
					if err := os.WriteFile(filepath.Join(dir, f), []byte("#"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if c.openRest {
				if err := os.WriteFile(restore.Path(ops), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			w := &treeWatchRunner{verbRunner: verbRunner{fail: c.fail}}
			bd := e.Backup
			bd.Run = w
			// The live data directory is a temporary one: the scratch sweep of a non-root Linux runner may not reach /var/lib/docker (JN8-1).
			_, err := stageRehearsalRelease(context.Background(), e, bd, RehearsalStage{File: filepath.Join(ops, "none.tar"), RootHash: h, Tag: "1.2.0", BaseRelease: "1.0.0", PGData: filepath.Join(ops, "pgdata")})
			if err == nil {
				t.Fatal("a missing file was staged")
			}
			old := filepath.ToSlash(filepath.Join(tree, "releases", "1.2.0")) + "/scripts/host-rehearsal.sh teardown"
			down := false
			for _, call := range w.calls {
				if call == old {
					down = true
				}
			}
			if down != c.wantDown {
				t.Fatalf("teardown by the old tree's script %v, want %v: %q", down, c.wantDown, w.calls)
			}
			for _, there := range w.scriptThere {
				if !there {
					t.Fatal("a teardown ran after the script it needs was gone")
				}
			}
			if _, serr := os.Stat(tree); (serr == nil) != c.wantTree {
				t.Fatalf("tree present %v, want %v", serr == nil, c.wantTree)
			}
			// The refusal names the way out when the tree is kept, and is the unpack's own when the stage went on.
			// A tree of several releases is the one case ctrlz-host cannot take down: its words send the operator to the folder, not to a command that cannot help (JN6-2).
			hand := len(c.releases) > 1
			if kept := strings.Contains(err.Error(), "restore cleanup"); kept == (c.wantStage || hand) {
				t.Fatalf("stage went on %v, error %q", c.wantStage, err)
			}
			if hand != strings.Contains(err.Error(), "remove the folder by hand") {
				t.Fatalf("hand-removal hint %v, error %q", !hand, err)
			}
		})
	}
}
