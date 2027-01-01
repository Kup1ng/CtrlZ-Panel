package hostops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// The release tree is /opt/ctrlz/releases/<name>/ with /opt/ctrlz/current naming the one in use (p6-ops 9.3, p7-admin-ops 10.9 items 4
// and 5). `ctrlz upgrade`, `ctrlz rollback` and the restore's version switch all move that one link, so they share this file.

// errKeptSignature is the reason inside ErrReleaseNotKept when manifest.json does not verify against the installed root. It is
// told apart because a changed root does that to every release signed before it, with no file changed.
var errKeptSignature = errors.New("the signature of manifest.json does not hold")

// Errors the restore and the rollback map to words of their own.
var (
	// ErrReleaseNotKept is a release that is not under releases/ or whose files are not the ones its own manifest.json lists.
	ErrReleaseNotKept = errors.New("the release is not kept on this host, or its files do not match its manifest")
	// ErrReleaseOlderThanBase is a release below the one a backup base was made under: a restore must not run older code on newer data.
	ErrReleaseOlderThanBase = errors.New("the release is older than the one the backup was made under")
	// ErrReleaseInUse is a file whose release has the name of the one in use but is not the same files: it is no newer release.
	ErrReleaseInUse = errors.New("the release in use differs from the file given under the same name")
	// ErrReleaseNameTaken is a file whose release has the name of another kept release that is intact: replacing it would take away a
	// release a rollback may need, before the preflight has said whether the file is wanted at all (C3-SEC-R2-3).
	ErrReleaseNameTaken = errors.New("another intact release is kept under the name of this file")
	// ErrReleaseOlderBuild is a file that is an older build of a release name whose newer build is kept: a superseded file, signed and
	// unexpired, must not replace the fixed copy (C3-SEC-W22-6).
	ErrReleaseOlderBuild = errors.New("a newer build of this release is kept under the name of this file")
	// ErrBaseReleaseUnknown is a restore switch that was not told the release of the backup base, and was not told to go without it.
	ErrBaseReleaseUnknown = errors.New("the release the backup was made under is not known, so the older-than-base check cannot be made")
	// ErrRestoreSwitchNoRunID is a restore switch given a recorder and no run id: its row could not keep its id over a resume.
	ErrRestoreSwitchNoRunID = errors.New("the restore switch records a row and was given no restore run id to derive it from")
)

// maxKeptManifest bounds manifest.json of a kept release; ReadArchive holds the signed one to a smaller size.
const maxKeptManifest = 4 << 20

// ReleaseTree is the install tree: Opt is /opt/ctrlz and Trust is /etc/ctrlz/trust, where versions.json is.
type ReleaseTree struct {
	Opt   string
	Trust string
	// Root is the root of trust of the host. When it is set, VerifyKept also checks the signature of a kept release's manifest.json against
	// it, so a directory that is only self-consistent (a copy brought from another host, files and a manifest edited together) is no target
	// of a rollback or a restore. Expiry is not judged: a rollback must work after a release has expired. A nil Root fails closed: a tree
	// with no root refuses every kept release, unless NoSignature says the caller has none on purpose (a test). The upgrade, the rollback and
	// the restore's switch all run a kept directory as root, so a zero value must not turn the check off (C3-SEC-W22R3-3).
	Root *signv1.Root
	// NoSignature leaves the signature check out when Root is nil. It is for tests; no wiring of the tool sets it.
	NoSignature bool
	// Trusted says whether a file's owner and mode are acceptable; nil means root's and not writable by group or other. A test that is
	// not root (or runs where file modes mean nothing) gives its own.
	Trusted func(os.FileInfo) bool
	// SetLink moves a link; nil is setLink (a rename over the old link, which is atomic on Linux). A test on a system that cannot rename over a
	// link gives its own.
	SetLink func(link, target string) error
}

// KeptRelease is one directory of releases/ read as far as release.json and manifest.json go. Reading it proves nothing: VerifyKept does.
type KeptRelease struct {
	Name     string
	Dir      string
	Info     release.ReleaseInfo
	Manifest *signv1.Manifest
}

func (t ReleaseTree) releases() string { return filepath.Join(t.Opt, "releases") }

func (t ReleaseTree) trusted(fi os.FileInfo) bool {
	if t.Trusted != nil {
		return t.Trusted(fi)
	}
	uid, _, ok := ownerOf(fi)
	return rootOwned(uid, ok, fi.Mode())
}

// rootOwned is the rule for one file of a kept release: its owner is known and is root, and neither the group nor others may write it.
func rootOwned(uid int, known bool, mode os.FileMode) bool {
	return known && uid == 0 && mode.Perm()&0o022 == 0
}

// Current is the name of the release in use, empty when there is none.
func (t ReleaseTree) Current() (string, error) { return currentVersion(t.Opt) }

// Read reads one kept release by name. The name must be one path element of a release name, so a name from a command line or a file
// cannot reach out of releases/.
func (t ReleaseTree) Read(name string) (KeptRelease, error) {
	if _, err := release.ParseVersion(name); err != nil {
		return KeptRelease{}, ErrReleaseNotKept
	}
	dir := filepath.Join(t.releases(), name)
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return KeptRelease{}, ErrReleaseNotKept
	}
	info, err := readReleaseInfo(filepath.Join(dir, "release.json"))
	if err != nil || info.Release != name {
		return KeptRelease{}, ErrReleaseNotKept
	}
	m, err := readKeptManifest(filepath.Join(dir, manifest.ArchiveManifestName))
	if err != nil {
		return KeptRelease{}, ErrReleaseNotKept
	}
	return KeptRelease{Name: name, Dir: dir, Info: info, Manifest: m}, nil
}

// readKeptManifest decodes the signed manifest.json of a kept release without checking its signature or expiry: the signature was
// checked when the release was unpacked, and an expired manifest must not stop a rollback (the node's `ctrlz-verify kept` is the same).
func readKeptManifest(file string) (*signv1.Manifest, error) {
	_, m, err := readKeptEnvelope(file)
	return m, err
}

// readKeptEnvelope is readKeptManifest that also returns the signed envelope.
func readKeptEnvelope(file string) (*signv1.Envelope, *signv1.Manifest, error) {
	b, err := readCapped(file, maxKeptManifest)
	if err != nil {
		return nil, nil, err
	}
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(b, env); err != nil {
		return nil, nil, errors.New("manifest.json does not decode")
	}
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(env.Payload, m); err != nil {
		return nil, nil, errors.New("manifest.json holds no manifest")
	}
	if m.Kind != signv1.Kind_KIND_PANEL {
		return nil, nil, errors.New("manifest.json is not a panel manifest")
	}
	return env, m, nil
}

// verifySigned checks the signature and the key chain of a kept release's manifest.json as of the day it was made (created_at, which the
// signature covers), so that an expired manifest or root still rolls back. The manifest it proves must be the one VerifyKept read.
func (t ReleaseTree) verifySigned(k KeptRelease) error {
	env, m, err := readKeptEnvelope(filepath.Join(k.Dir, manifest.ArchiveManifestName))
	if err != nil {
		return err
	}
	signed, err := manifest.VerifyManifest(env, t.Root, signv1.Kind_KIND_PANEL, m.CreatedAt)
	if err != nil {
		return fmt.Errorf("%w: %w", errKeptSignature, err)
	}
	if !proto.Equal(signed, k.Manifest) {
		return errors.New("manifest.json is not the manifest that was read")
	}
	return nil
}

// Kept lists every readable release of releases/, oldest manifest version first. A directory that does not read as a release (a
// leftover .unpack-* directory, a stray file) is left out, not an error.
func (t ReleaseTree) Kept() ([]KeptRelease, error) {
	ents, err := os.ReadDir(t.releases())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []KeptRelease
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") || !e.IsDir() {
			continue
		}
		if k, err := t.Read(e.Name()); err == nil {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manifest.Version < out[j].Manifest.Version })
	return out, nil
}

// VerifyKept is the check that a kept release is the one that was signed: every directory and file is root's and not writable by group
// or other, nothing is a link or a device, every file the manifest lists has its size and SHA-256, and there is no file it does not list
// but the empty mark of chrony's start. A release is run as root (its tool, its units, its scripts), so a file an unprivileged user could have changed after the unpack is
// refused here, before a rollback or a restore points the host at it.
func (t ReleaseTree) VerifyKept(k KeptRelease) error {
	if k.Manifest == nil {
		return ErrReleaseNotKept
	}
	if t.Root != nil {
		if err := t.verifySigned(k); err != nil {
			return fmt.Errorf("%w: %w", ErrReleaseNotKept, err)
		}
	} else if !t.NoSignature {
		return fmt.Errorf("%w: the tree has no root of trust to check the signature of manifest.json against", ErrReleaseNotKept)
	}
	want := map[string]*signv1.FileEntry{}
	for _, f := range k.Manifest.Files {
		want[f.Path] = f
	}
	seen := map[string]bool{}
	err := filepath.WalkDir(k.Dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		// Every refusal names the file by its path in the release: the operator has to find it, and several directories hold a file of one name.
		rel, err := filepath.Rel(k.Dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !t.trusted(fi) {
			return fmt.Errorf("%s is not root's or is writable by others", rel)
		}
		if d.IsDir() {
			return nil
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a plain file", rel)
		}
		if rel == manifest.ArchiveManifestName {
			return nil
		}
		// Written by `install` and `adopt` after the unpack (ntsstart.go). Only its time is read, so an empty one changes nothing of the
		// release, and refusing it closed the way back to every release that had one.
		if rel == ntsMarkInRelease && fi.Size() == 0 {
			return nil
		}
		fe, ok := want[rel]
		if !ok {
			return fmt.Errorf("%s is not in the manifest", rel)
		}
		seen[rel] = true
		return checkFileEntry(p, fe)
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrReleaseNotKept, err)
	}
	for p := range want {
		if !seen[p] {
			return fmt.Errorf("%w: %s is missing", ErrReleaseNotKept, p)
		}
	}
	return nil
}

func checkFileEntry(p string, fe *signv1.FileEntry) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if uint64(n) != fe.Size || !bytes.Equal(h.Sum(nil), fe.Sha256) {
		return fmt.Errorf("%s does not match its manifest entry", fe.Path)
	}
	return nil
}

// Switch points /opt/ctrlz/current at a kept release, by the rename of a new link over the old one. A link that already names it is done.
func (t ReleaseTree) Switch(name string) error {
	if cur, err := t.Current(); err == nil && cur == name {
		return nil
	}
	set := t.SetLink
	if set == nil {
		set = setLink
	}
	return set(filepath.Join(t.Opt, "current"), filepath.Join(t.releases(), name))
}

// ErrArchiveChanged is a release file whose bytes at the unpack are not the bytes that were hashed to name the run.
var ErrArchiveChanged = errors.New("the release file changed while it was being read")

// Stage unpacks a release file into releases/.unpack-*, verifies it with ReadArchive (kind panel, highest the manifest version in use)
// and renames it to releases/<name>. A release of that name that is already kept and still matches its own manifest is reused and the new
// copy dropped, so a second run of the same upgrade changes nothing; one that does not match is replaced unless it is the one in use.
func (t ReleaseTree) Stage(archive string, root *signv1.Root, now int64, highest uint64) (KeptRelease, error) {
	f, err := os.Open(archive)
	if err != nil {
		return KeptRelease{}, errors.New("the release file is not readable")
	}
	defer f.Close()
	k, _, err := t.StageFile(f, "", root, now, highest)
	return k, err
}

// StageFile is Stage over a file the caller holds open. When wantSHA (hex SHA-256) is not empty the file is read from its start, hashed as
// the unpack reads it, and refused with ErrArchiveChanged unless the hash is wantSHA: the run's identity in upgrade.json is that hash, and
// a file swapped or rewritten between the hash and the unpack must not be staged under it (C3-SEC-10). created says this call put the
// directory in place, so a caller whose preflight then refuses can take it out again with Unstage (C3-SEC-8).
func (t ReleaseTree) StageFile(f *os.File, wantSHA string, root *signv1.Root, now int64, highest uint64) (k KeptRelease, created bool, err error) {
	for _, dir := range []string{t.Opt, t.releases()} {
		if err := ownDir(dir); err != nil {
			return KeptRelease{}, false, err
		}
	}
	tmp, err := os.MkdirTemp(t.releases(), ".unpack-*")
	if err != nil {
		return KeptRelease{}, false, err
	}
	defer os.RemoveAll(tmp)
	var src io.Reader = f
	var h hash.Hash
	if wantSHA != "" {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return KeptRelease{}, false, errors.New("the release file is not readable")
		}
		h = sha256.New()
		src = io.TeeReader(f, h)
	}
	if _, err := unpackReader(src, root, now, func(signv1.Kind) uint64 { return highest }, tmp); err != nil {
		return KeptRelease{}, false, err
	}
	if h != nil {
		// The reader may stop at the end of the archive proper; the rest of the file is part of what was hashed.
		if _, err := io.Copy(h, f); err != nil {
			return KeptRelease{}, false, errors.New("the release file is not readable")
		}
		if hex.EncodeToString(h.Sum(nil)) != wantSHA {
			return KeptRelease{}, false, ErrArchiveChanged
		}
	}
	// os.MkdirTemp makes 0700; the release directory is read by the services' users like the files in it (C3-SEC-2).
	if err := os.Chmod(tmp, 0o755); err != nil {
		return KeptRelease{}, false, err
	}
	info, err := readReleaseInfo(filepath.Join(tmp, "release.json"))
	if err != nil {
		return KeptRelease{}, false, err
	}
	if _, err := release.ParseVersion(info.Release); err != nil {
		return KeptRelease{}, false, errors.New("release.json does not name a dotted decimal release")
	}
	dst := filepath.Join(t.releases(), info.Release)
	if _, err := os.Lstat(dst); err == nil {
		if k, rerr := t.Read(info.Release); rerr == nil && t.VerifyKept(k) == nil {
			nk, nerr := readKeptManifest(filepath.Join(tmp, manifest.ArchiveManifestName))
			if nerr == nil && nk.Version == k.Manifest.Version {
				return k, false, nil
			}
			// An intact release of this name that is not this file may be the target of a rollback, and the preflight that judges the file
			// has not run yet: it stays, and the file is refused (the one in use has its own word). One that is above the release in
			// use can never be a rollback target (a run that stopped at a node, a rolled-back run and --nodes-only leave such a copy), so
			// a fix rebuilt under the same name replaces it, after the new copy itself has been checked against its own manifest; without
			// that the operator would have to remove the old directory by hand (C3-R3-3).
			cur, _ := t.Current()
			if cur == info.Release {
				return KeptRelease{}, false, ErrReleaseInUse
			}
			if !t.aboveCurrent(k, cur) {
				return KeptRelease{}, false, ErrReleaseNameTaken
			}
			// Only a newer build replaces the kept one: a rebuild that fixes a defect has a higher manifest version, and an older signed file
			// of the same name would put the defect back.
			if nerr == nil && nk.Version < k.Manifest.Version {
				return KeptRelease{}, false, ErrReleaseOlderBuild
			}
			if nerr != nil || t.VerifyKept(KeptRelease{Name: info.Release, Dir: tmp, Manifest: nk}) != nil {
				return KeptRelease{}, false, ErrReleaseNotKept
			}
		} else if cur, _ := t.Current(); cur == info.Release {
			// A directory that does not read or does not match its manifest is no rollback target, so the signed copy replaces it, unless
			// it is the one in use.
			return KeptRelease{}, false, ErrReleaseInUse
		}
		if err := os.RemoveAll(dst); err != nil {
			return KeptRelease{}, false, err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return KeptRelease{}, false, err
	}
	k, err = t.Read(info.Release)
	return k, err == nil, err
}

// aboveCurrent says k is a kept release that no rollback from the release in use could ever pick: it is not below it in both orders
// (cameBefore), and the release in use is readable, so the judgement is made on what is there and not on a guess.
func (t ReleaseTree) aboveCurrent(k KeptRelease, cur string) bool {
	if cur == "" {
		return false
	}
	ck, err := t.Read(cur)
	return err == nil && !cameBefore(k, ck)
}

// Unstage takes a release that StageFile just put in place out again, because the preflight refused it. A refused file must not stay
// under releases/, where a later rollback could take it for the previous release (C3-SEC-8). The release in use is never removed.
func (t ReleaseTree) Unstage(k KeptRelease) {
	if cur, _ := t.Current(); cur == k.Name {
		return
	}
	_ = os.RemoveAll(k.Dir)
}

// Prune removes the oldest releases (by manifest version), keeping the keep newest and the one in use whatever its age, and every
// leftover .unpack-* directory. It returns the names it removed.
func (t ReleaseTree) Prune(keep int) ([]string, error) { return t.pruneKeeping(keep, "") }

// pruneKeeping is Prune that also keeps the release named by protect, the one a rollback goes back to. The newest three by manifest
// version may be releases that never ran (a run that stopped at a node, a --nodes-only run, one that failed), and the release that did run
// before the one in use must not be dropped for them (C3-R3-1).
func (t ReleaseTree) pruneKeeping(keep int, protect string) ([]string, error) {
	cur, err := t.Current()
	if err != nil {
		return nil, err
	}
	ents, _ := os.ReadDir(t.releases())
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".unpack-") {
			_ = os.RemoveAll(filepath.Join(t.releases(), e.Name()))
		}
	}
	kept, err := t.Kept()
	if err != nil {
		return nil, err
	}
	var gone []string
	for i := 0; i < len(kept)-keep; i++ {
		if kept[i].Name == cur || (protect != "" && kept[i].Name == protect) {
			continue
		}
		if err := os.RemoveAll(kept[i].Dir); err != nil {
			return gone, err
		}
		gone = append(gone, kept[i].Name)
	}
	return gone, nil
}

// RestoreSwitch is what the restore gives the version switch of step 4 (p7-admin-ops 9.6).
type RestoreSwitch struct {
	Tree ReleaseTree
	// Release is N, the release the restore runs under; BaseRelease is the release the backup base was made under. An empty BaseRelease
	// is refused unless AllowUnknownBase is set: a restore that cannot say what its base was made under would run older code on newer
	// data without a refusal (C3-R2-8).
	Release, BaseRelease string
	AllowUnknownBase     bool
	// Compose loads the images (the verbs image-id and load of host-compose.sh).
	Compose Composer
	Out     io.Writer
	// Rec, when set, makes the switch an ops_runs row of class panel (kind rollback when N is below the release that was in use, else
	// upgrade, state ok, manifest_version of N). Without it the panel class row of the worker's fold (T-360) keeps naming the release that
	// was in use before the restore, since it reads only these two kinds (W22 C3, F1). The recorder spools while the admin container is
	// down, which is the case here: the restore has stopped the stack. RunID is the id of the restore run; the row's id is derived from
	// it, so a resumed restore sends the same row again instead of adding one. Now is the clock, nil for the system's.
	Rec   UpgradeRecorder
	RunID string
	Now   func() time.Time
}

// CheckRestoreSwitch is every refusal of SwitchReleaseForRestore and nothing else: it reads the tree and versions.json and changes nothing, so
// the restore can say "this release is refused" at step 1, before any service stops, and again at step 4, before the data is moved on. The two
// calls judge the same facts, so a release that passes the first and is refused by the second means the host changed in between.
func CheckRestoreSwitch(in RestoreSwitch) error {
	_, _, _, err := in.judge(true)
	return err
}

// judge reads the kept release, the link and versions.json and applies every refusal of the switch. It returns what the switch goes on with.
// verify says whether the release is hashed file by file (VerifyKept, several GiB with its images): the check at step 1, the check at step 4 and the
// switch do it, and RecordsSwitch, which only needs the link and versions.json, does not, so the stopped restore hashes the release twice and not three times
// (JR2-5).
func (in RestoreSwitch) judge(verify bool) (k KeptRelease, cur string, before trust.Versions, err error) {
	if k, err = in.Tree.Read(in.Release); err != nil {
		return k, "", before, err
	}
	if verify {
		if err = in.Tree.VerifyKept(k); err != nil {
			return k, "", before, err
		}
	}
	if in.BaseRelease == "" && !in.AllowUnknownBase {
		return k, "", before, ErrBaseReleaseUnknown
	}
	if in.BaseRelease != "" {
		c, cerr := release.CompareVersions(in.Release, in.BaseRelease)
		if cerr != nil {
			return k, "", before, fmt.Errorf("the backup's release is not a release name: %w", cerr)
		}
		if c < 0 {
			return k, "", before, ErrReleaseOlderThanBase
		}
	}
	if cur, err = in.Tree.Current(); err != nil {
		return k, "", before, err
	}
	// versions.json names the release in use before the first call and N after it has finished, so a resumed call can tell a switch that was
	// done and recorded from one that was cut between the link and versions.json (C3-R4-7).
	before, verr := trust.ReadVersions(in.Tree.Trust)
	// The highest min_version this host ever put in use binds whatever the link says: the link may be missing (a damaged host) or hand-moved
	// to N, and the release with the known defect is exactly the one a restore must refuse. versions.json only rises and holds the signed
	// floor of every release put in use (C3-SEC-R3-3, C3-SEC-W22R3-2). A file that cannot be read stops a switch that changes the release; a
	// resume (the link already on N) has nothing left to judge by it.
	if verr != nil && cur != in.Release {
		return k, cur, before, errors.New("versions.json could not be read, so the highest min_version cannot be judged")
	}
	if verr == nil && k.Manifest.Version < before.MinVersion {
		return k, cur, before, manifest.ErrBelowMinVersion
	}
	if cur != "" && cur != in.Release {
		// The release in use may be the very thing the restore is for (its directory damaged, its manifest unreadable while the link still
		// names it). Its own minimum version then cannot be read, and the highest min_version of versions.json, judged above, is what binds;
		// the restore says so and goes on (C3-W22R2-2).
		if ck, rerr := in.Tree.Read(cur); rerr == nil {
			if err = manifest.CheckRollbackTarget(ck.Manifest, k.Manifest.Version); err != nil {
				return k, cur, before, err
			}
		} else if in.Out != nil {
			fmt.Fprintf(in.Out, "restore: the release in use (%s) cannot be read; its minimum version is judged by the highest one this host recorded\n", cur)
		}
	}
	return k, cur, before, nil
}

// SwitchReleaseForRestore is the one change of the release a restore makes (p7-admin-ops 9.6 step 4). It is called after every service
// and postgres are stopped and before the base is extracted, so the configuration files and the images of the later steps are N's. It
// refuses, changing nothing, when N is not kept or does not match its manifest, when N is older than the base's release, or when the
// manifest in use refuses N's version (CheckRollbackTarget). Then it loads N's images (one already held is skipped), moves the link and
// writes versions.json with panel N and the higher node version of the two. It runs no ApplyHost: the newer tool and units stay. A link
// that already names N is success, so a resumed restore repeats the call.
func SwitchReleaseForRestore(ctx context.Context, in RestoreSwitch) error {
	// A row with no run to derive its id from would be sent again, as a new row, by every resume that finds the link on N (C3-W22R3-8).
	if in.Rec != nil && in.RunID == "" {
		return ErrRestoreSwitchNoRunID
	}
	k, cur, before, err := in.judge(true)
	if err != nil {
		return err
	}
	if in.Compose == nil {
		return errors.New("the version switch has no way to load images")
	}
	if err := loadImageDir(ctx, in.Compose, filepath.Join(k.Dir, "images"), true); err != nil {
		return err
	}
	if err := in.Tree.Switch(in.Release); err != nil {
		return err
	}
	// The row goes right after the link and before versions.json. A call cut after the link finds the link on N and versions.json still on
	// the old release, and sends the same row again with the same id, kind and from; a call cut after versions.json has sent it already. The
	// other order left a window in which the switch was "done" and the row had never been sent (C3-SEC-W22R2-4).
	if from, ok := switchRowFrom(cur, before, in.Release); ok {
		in.recordSwitch(ctx, from, k)
	}
	if err := trust.UpdateVersions(in.Tree.Trust, func(v *trust.Versions) {
		// min_version is never lowered by a restore; N's own may raise it.
		raiseVersions(v, k)
	}); err != nil {
		return err
	}
	if in.Out != nil {
		fmt.Fprintf(in.Out, "restore: the host runs release %s\n", in.Release)
	}
	return nil
}

// switchRowFrom says whether a call that finds the link on cur and versions.json as before writes the switch row, and the release in use before.
// cur != N is the first call. The other case is a call that came after a cut between the link and versions.json: the link was moved and the
// row may never have been sent, and the release in use before is the one versions.json still named. A call that finds both on N has nothing to
// record; the restore then writes the in-use row of RecordRestoreInUse (J2).
func switchRowFrom(cur string, before trust.Versions, n string) (from string, ok bool) {
	switch {
	case cur != n:
		return cur, true
	case before.Panel != n && release.ValidName(before.Panel):
		return before.Panel, true
	}
	return "", false
}

// RecordsSwitch says whether SwitchReleaseForRestore, called now, would write a switch row. The restore asks before the call and keeps the answer
// in restore.json, so that step 10 writes the in-use row only for a restore whose switch wrote none (J2). It changes nothing.
func (in RestoreSwitch) RecordsSwitch() (bool, error) {
	_, cur, before, err := in.judge(false)
	if err != nil {
		return false, err
	}
	_, ok := switchRowFrom(cur, before, in.Release)
	return ok, nil
}

// RecordRestoreInUse writes the panel class row for the release the link names after a restore (9.6 step 10). The restored ops_runs holds the
// rows of the time the database was restored to, so without it the newest ok panel row, which the class row of T-360 and GET /ops/upgrade read,
// names an older release than the one in use (a restore to a time before the newest upgrade, a new server restoring an old chain, `--release` on the
// release already in use). The row is kind upgrade and carries no judgement of the way back, like the switch row. Its id comes from the restore's
// run id, so a resume sends the same row. A row that cannot be sent is told and never fails the restore.
func RecordRestoreInUse(ctx context.Context, in RestoreSwitch) error {
	if in.Rec == nil {
		return nil
	}
	if in.RunID == "" {
		return ErrRestoreSwitchNoRunID
	}
	cur, err := in.Tree.Current()
	if err != nil || cur == "" {
		return errors.New("the release in use cannot be read, so the in-use row cannot be written")
	}
	// Read, not VerifyKept: the release in use is what runs, and a damaged copy of it must not stop the record of what the link names.
	k, err := in.Tree.Read(cur)
	if err != nil {
		return fmt.Errorf("the release in use cannot be read: %w", err)
	}
	in.recordRelease(ctx, "restore-inuse:"+in.RunID, "", k)
	return nil
}

// recordSwitch writes the run row of a switch that happened. A row that cannot be sent is told and never fails the restore: the files
// are in place, and the restore's own record is the one that decides its outcome.
func (in RestoreSwitch) recordSwitch(ctx context.Context, from string, to KeptRelease) {
	in.recordRelease(ctx, "restore-switch:"+in.RunID, from, to)
}

// recordRelease is the row of a release put in use by a restore; idKey, with the release name, is what the id of a resumed call derives from.
func (in RestoreSwitch) recordRelease(ctx context.Context, idKey, from string, to KeptRelease) {
	if in.Rec == nil {
		return
	}
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}
	// A rollback only when the release that was in use is above N; an upgrade otherwise, which is also what a host with no link says
	// (spec 17(c), C3-SEC-W22-5). The kind comes from the first call's own facts and is the same for the id of a resumed one.
	kind := opsrec.KindUpgrade
	if c, err := release.CompareVersions(from, to.Name); err == nil && c > 0 {
		kind = opsrec.KindRollback
	}
	// step_host ok says the run put the release in use. The page (leavesWayBackAlone) reads a kind-upgrade row with no host step as a run that moved
	// nothing and borrows the way back of an older run; after a restore that judgement is stale, since the database was replaced and the link may have
	// moved (JR2-SEC-1). The row carries no judgement of its own, so the page shows no way back rather than an old one.
	d := opsrec.UpgradeDetail{Class: "panel", To: to.Name, ManifestVersion: int64(to.Manifest.Version), Code: to.Info.Code,
		Steps: map[string]string{opsrec.StepHost: opsrec.StepOK}}
	// The kept releases, as the run rows of an upgrade carry them, so GET /ops/upgrade names what is staged above the one in use.
	if kept, err := in.Tree.Kept(); err == nil {
		for _, k := range kept {
			d.Releases = append(d.Releases, k.Name)
		}
	}
	if from != to.Name && release.ValidName(from) {
		d.From = from
	}
	id := newRunID()
	if in.RunID != "" {
		id = uuid.NewSHA1(uuid.NameSpaceOID, []byte(idKey+":"+to.Name)).String()
	}
	t := now()
	if err := recordUpgradeRun(ctx, in.Rec, id, kind, opsrec.StateOK, t, t, d); err != nil && in.Out != nil {
		fmt.Fprintf(in.Out, "restore: the record of the release switch was not sent: %v\n", err)
	}
}

// PruneResult is what Prune removed: the names of the releases and the image tags that no kept release names any more.
type PruneResult struct {
	Names  []string
	Images []string
}

// pruneWithImages is Prune that also says which image tags went with the removed releases and are named by none that stay. A tag is read
// from the image archives of the release before its directory goes.
func (t ReleaseTree) pruneWithImages(keep int, protect string) (PruneResult, error) {
	cur, err := t.Current()
	if err != nil {
		return PruneResult{}, err
	}
	kept, err := t.Kept()
	if err != nil {
		return PruneResult{}, err
	}
	stay := map[string]bool{}
	var drop []KeptRelease
	for i, k := range kept {
		if i >= len(kept)-keep || k.Name == cur || (protect != "" && k.Name == protect) {
			for _, tag := range imageTags(k.Dir) {
				stay[tag] = true
			}
		} else {
			drop = append(drop, k)
		}
	}
	var res PruneResult
	seen := map[string]bool{}
	for _, k := range drop {
		for _, tag := range imageTags(k.Dir) {
			if !stay[tag] && !seen[tag] {
				seen[tag] = true
				res.Images = append(res.Images, tag)
			}
		}
	}
	res.Names, err = t.pruneKeeping(keep, protect)
	return res, err
}

// imageTags lists the tags of the image archives of a release, as ImageIdentity reads them; an archive that does not read names none.
func imageTags(dir string) []string {
	ents, err := os.ReadDir(filepath.Join(dir, "images"))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".tar") || !e.Type().IsRegular() {
			continue
		}
		if tags, _, err := ImageIdentity(filepath.Join(dir, "images", e.Name())); err == nil {
			out = append(out, tags...)
		}
	}
	return out
}

// UnkeptImageTags lists the image tags that the archives of stagedDir/images carry and that no release kept under live names. A rehearsal of a
// release that is not installed loads its images into the host's Docker, and the tags it leaves there are what a later `ctrlz upgrade` or
// `restore full --release` of a rebuilt release of the same name refuses ("the tag is on this host with another image"). A tag that a kept release
// names stays: a rollback may need it, and it is what the rehearsal found already held (JR2-SEC-2).
func UnkeptImageTags(stagedDir string, live ReleaseTree) ([]string, error) {
	kept, err := live.Kept()
	if err != nil {
		return nil, err
	}
	stay := map[string]bool{}
	for _, k := range kept {
		for _, tag := range imageTags(k.Dir) {
			stay[tag] = true
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, tag := range imageTags(stagedDir) {
		if !stay[tag] && !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	return out, nil
}

// imageTagsStrict is imageTags for the one caller that removes images (DropKeptImageTags): a release whose tags cannot be read is an error, not a release that names
// none. An images/ directory that is not there names none (a release with no archives); one that cannot be listed, or an archive that does not parse, means the
// answer "these tags are free" would be a guess, and docker removes a tag even under a running container.
func imageTagsStrict(dir string) ([]string, error) {
	ents, err := os.ReadDir(filepath.Join(dir, "images"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the images of a release cannot be listed: %w", err)
	}
	var out []string
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".tar") || !e.Type().IsRegular() {
			continue
		}
		tags, _, err := ImageIdentity(filepath.Join(dir, "images", e.Name()))
		if err != nil {
			return nil, errors.New("an image archive of a release cannot be read")
		}
		out = append(out, tags...)
	}
	return out, nil
}

// DropKeptImageTags removes from tags every one that a release under releases/ names now, and returns what is left. UnkeptImageTags answers once, when a
// rehearsal is staged; the list it wrote is acted on later (the next stage, `restore cleanup`, the nightly run), possibly after the staged release became
// kept or current through `ctrlz upgrade` or `restore full --release` (JR3-SEC-1). A third-party image that two releases share carries both tags, and
// `docker image rm` of one tag removes it even while a container runs on it, so the stack would not come back after the next recreate. The directories
// are listed, not only the readable releases, and the one the link names is always counted. An unreadable release is no reason to remove its tags, so the tags of
// every listed release are read strictly: a directory or an archive that cannot be read is an error and the caller removes nothing (JNS1-2).
func DropKeptImageTags(tags []string, live ReleaseTree) ([]string, error) {
	ents, err := os.ReadDir(live.releases())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	stay := map[string]bool{}
	hold := func(dir string) error {
		held, err := imageTagsStrict(dir)
		for _, tag := range held {
			stay[tag] = true
		}
		return err
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), ".") && e.IsDir() {
			if err := hold(filepath.Join(live.releases(), e.Name())); err != nil {
				return nil, err
			}
		}
	}
	if cur, cerr := live.Current(); cerr == nil && cur != "" {
		if err := hold(filepath.Join(live.releases(), cur)); err != nil {
			return nil, err
		}
	}
	var out []string
	for _, tag := range tags {
		if !stay[tag] {
			out = append(out, tag)
		}
	}
	return out, nil
}
