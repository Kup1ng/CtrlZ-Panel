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

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// The release tree is /opt/ctrlz/releases/<name>/ with /opt/ctrlz/current naming the one in use (p6-ops 9.3, p7-admin-ops 10.9 items 4
// and 5). `ctrlz upgrade`, `ctrlz rollback` and the restore's version switch all move that one link, so they share this file.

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
	// ErrBaseReleaseUnknown is a restore switch that was not told the release of the backup base, and was not told to go without it.
	ErrBaseReleaseUnknown = errors.New("the release the backup was made under is not known, so the older-than-base check cannot be made")
)

// maxKeptManifest bounds manifest.json of a kept release; ReadArchive holds the signed one to a smaller size.
const maxKeptManifest = 4 << 20

// ReleaseTree is the install tree: Opt is /opt/ctrlz and Trust is /etc/ctrlz/trust, where versions.json is.
type ReleaseTree struct {
	Opt   string
	Trust string
	// Root is the root of trust of the host. When it is set, VerifyKept also checks the signature of a kept release's manifest.json against
	// it, so a directory that is only self-consistent (a copy brought from another host, files and a manifest edited together) is no target
	// of a rollback or a restore. Expiry is not judged: a rollback must work after a release has expired. A nil Root leaves the check out,
	// which is for a caller that has no root at hand; the real wiring of upgrade and rollback sets it (C3-SEC-R3-5).
	Root *signv1.Root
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
		return fmt.Errorf("the signature of manifest.json does not hold: %w", err)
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
// or other, nothing is a link or a device, every file the manifest lists has its size and SHA-256, and there is no file it does not list.
// A release is run as root (its tool, its units, its scripts), so a file an unprivileged user could have changed after the unpack is
// refused here, before a rollback or a restore points the host at it.
func (t ReleaseTree) VerifyKept(k KeptRelease) error {
	if k.Manifest == nil {
		return ErrReleaseNotKept
	}
	if t.Root != nil {
		if err := t.verifySigned(k); err != nil {
			return fmt.Errorf("%w: %v", ErrReleaseNotKept, err)
		}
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
		if !t.trusted(fi) {
			return fmt.Errorf("%s is not root's or is writable by others", d.Name())
		}
		if d.IsDir() {
			return nil
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a plain file", d.Name())
		}
		rel, err := filepath.Rel(k.Dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == manifest.ArchiveManifestName {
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
	if err := os.MkdirAll(t.releases(), 0o755); err != nil {
		return KeptRelease{}, false, err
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
}

// SwitchReleaseForRestore is the one change of the release a restore makes (p7-admin-ops 9.6 step 4). It is called after every service
// and postgres are stopped and before the base is extracted, so the configuration files and the images of the later steps are N's. It
// refuses, changing nothing, when N is not kept or does not match its manifest, when N is older than the base's release, or when the
// manifest in use refuses N's version (CheckRollbackTarget). Then it loads N's images (one already held is skipped), moves the link and
// writes versions.json with panel N and the higher node version of the two. It runs no ApplyHost: the newer tool and units stay. A link
// that already names N is success, so a resumed restore repeats the call.
func SwitchReleaseForRestore(ctx context.Context, in RestoreSwitch) error {
	k, err := in.Tree.Read(in.Release)
	if err != nil {
		return err
	}
	if err := in.Tree.VerifyKept(k); err != nil {
		return err
	}
	if in.BaseRelease == "" && !in.AllowUnknownBase {
		return ErrBaseReleaseUnknown
	}
	if in.BaseRelease != "" {
		c, err := release.CompareVersions(in.Release, in.BaseRelease)
		if err != nil {
			return fmt.Errorf("the backup's release is not a release name: %w", err)
		}
		if c < 0 {
			return ErrReleaseOlderThanBase
		}
	}
	cur, err := in.Tree.Current()
	if err != nil {
		return err
	}
	if cur != "" && cur != in.Release {
		ck, err := in.Tree.Read(cur)
		if err != nil {
			return fmt.Errorf("the release in use cannot be read, so its minimum version cannot be judged: %w", err)
		}
		if err := manifest.CheckRollbackTarget(ck.Manifest, k.Manifest.Version); err != nil {
			return err
		}
		// The highest min_version this host ever put in use binds too, not only the one of the release now in use (C3-SEC-R3-3).
		v, err := trust.ReadVersions(in.Tree.Trust)
		if err != nil {
			return errors.New("versions.json could not be read, so the highest min_version cannot be judged")
		}
		if k.Manifest.Version < v.MinVersion {
			return manifest.ErrBelowMinVersion
		}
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
