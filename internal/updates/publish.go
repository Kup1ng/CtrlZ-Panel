package updates

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Publish is p6-ops 6.4: it makes the files of dir the active version of a data kind that nodes fetch (geoip, dnsroot), signed by the
// panel's catalog_key. It is the Publisher CAT's importer and O8b's root zone work are given, and the Engine is the one implementation.
//
// The version (4.3): a manifest of nil is an online run whose Date rule has passed, so the panel's clock may name it, and it takes the
// digits of now or the highest plus one when that is more; every other call (the bundle's own manifest inside an import, an empty one
// after a rollback or in a repeat) takes the highest plus one, which is above the version of any file that was read, so a wrong panel
// clock never enters a version. The signature is proved against the installed root before anything is kept, so a catalog_key the root
// does not name, or a root that has expired, publishes nothing, and nothing in the tree has changed when it fails.
func (e *Engine) Publish(ctx context.Context, kind Kind, dir string, m *Manifest) (uint64, error) {
	return e.publish(ctx, kind, dir, m, nil)
}

// publish is Publish with the time the content went into use: nil for new content, which goes into use now, and the replaced version's time
// for a signing again, which changes no content. The pages read activated_at as the age of what is in use, and a later activation is what
// ends the note of a rollback that did not go back (6.2 item 5).
func (e *Engine) publish(ctx context.Context, kind Kind, dir string, m *Manifest, since *time.Time) (uint64, error) {
	spec, ok := specOf(classOrNone(kind))
	if !ok || !spec.Published {
		return 0, ErrPublishKind
	}
	if e.cfg.CatalogKeyFile == "" {
		return 0, ErrNoCatalogKey
	}
	keyPEM, err := trust.ReadKeyFile(e.cfg.CatalogKeyFile)
	if err != nil {
		return 0, ErrNoCatalogKey
	}
	priv, err := trust.ParsePrivate(keyPEM)
	if err != nil {
		return 0, ErrNoCatalogKey
	}
	root, err := trust.ReadRootFile(filepath.Join(e.cfg.TrustDir, "root.json"))
	if err != nil {
		return 0, fmt.Errorf("%w: the root of trust cannot be read: %w", ErrPublishRefused, ErrRootOfTrust)
	}
	highest, err := e.highestOf(ctx, kind)
	if err != nil {
		return 0, err
	}
	now := e.now()
	version := highest + 1
	if m == nil {
		if v := manifest.VersionNumber(now.Unix()); v > version {
			version = v
		}
	}
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return 0, err
	}
	defer br.Close()
	stg, err := newStaging(br, "pub-")
	if err != nil {
		return 0, err
	}
	moved := false
	defer func() {
		if !moved {
			removeAll(br, stg)
		}
	}()
	files, err := copyDataFiles(dir, br, stg)
	if err != nil {
		return 0, err
	}
	// The tag of a root zone is its serial, proven on the staged copy (8.2). Other kinds carry none.
	var tag string
	if kind == signv1.Kind_KIND_DNSROOT && len(e.cfg.RootAnchors) > 0 {
		if tag, err = e.dnsrootTag(br, stg); err != nil {
			return 0, err
		}
	}
	mf := &signv1.Manifest{
		Kind: kind, Version: version, CreatedAt: now.Unix(), ExpiresAt: now.Unix() + dataDays*86_400, Files: files, Tag: tag,
	}
	if err := manifest.CheckManifest(mf); err != nil {
		return 0, fmt.Errorf("%w: the files of the manifest are refused: %w", ErrPublishRefused, err)
	}
	if err := manifest.CheckNodeFiles(mf); err != nil {
		return 0, fmt.Errorf("%w: the files are not those a node fetches of this kind: %w", ErrPublishRefused, err)
	}
	if err := manifest.CheckManifestFresh(mf, now.Unix(), highest); err != nil {
		return 0, fmt.Errorf("%w: the new version is refused by the freshness rule: %w", ErrPublishRefused, err)
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(mf)
	if err != nil {
		return 0, err
	}
	signed := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(kind), Payload: payload}
	if err := trust.SignManifest(signed, []ed25519.PrivateKey{priv}, root, now); err != nil {
		// The cause stays in the chain: PublishCode names a root or a grant that has ended.
		return 0, fmt.Errorf("%w: the root does not accept the catalog key's signature: %w: %w", ErrPublishRefused, ErrRootOfTrust, err)
	}
	raw, err := trust.EncodeEnvelope(signed)
	if err != nil {
		return 0, err
	}
	mh := sha256.Sum256(raw)
	mfile, err := createIn(br, stg, manifest.ArchiveManifestName)
	if err != nil {
		return 0, err
	}
	_, werr := mfile.Write(raw)
	if cerr := mfile.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return 0, werr
	}
	paths := []string{manifest.ArchiveManifestName}
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	if err := syncTree(br, stg, paths); err != nil {
		return 0, err
	}
	kn := KindName(kind)
	final := versionDir(kind, version)
	built := now.UTC()
	exp := time.Unix(mf.ExpiresAt, 0).UTC()
	err = e.db.Do(ctx, func(tx Tx) error {
		moved = false
		if _, err := tx.BundleStage(store.BundleStage{
			Kind: kn, Version: int64(version), SHA256: mh[:], ManifestSHA256: mh[:], StoreRef: final, Tag: tag, Origin: "built", Signer: "panel",
			SizeBytes: int64(len(raw)) + totalSize(files), BuiltAt: &built, ExpiresAt: &exp,
		}); err != nil {
			return err
		}
		removeAll(br, final)
		if err := br.MkdirAll(kn, 0o755); err != nil {
			return err
		}
		if err := br.Rename(stg, final); err != nil {
			return err
		}
		moved = true
		at := now
		if since != nil {
			at = *since
		}
		return tx.BundleActivate(kn, int64(version), at)
	})
	if err != nil {
		if moved {
			removeAll(br, final)
			moved = false
		}
		return 0, err
	}
	return version, nil
}

// ErrPublishKind is Publish's answer for a kind the panel does not sign by itself.
var ErrPublishKind = errors.New("updates: the panel signs only geoip and dnsroot")

// ErrPublishRefused wraps every answer of Publish that is a verdict on the content or on the root of trust (files a node may not fetch, a
// version the freshness rule refuses, a root that cannot be read or does not accept the catalog key), as opposed to a store or a disk
// that failed. A caller that records a failure against its class tells the two apart by it.
var ErrPublishRefused = errors.New("updates: the panel refuses to publish this")

// ErrNoCatalogKey is Publish's answer when the catalog_key cannot be read: nothing of a data kind is published until it can.
var ErrNoCatalogKey = errors.New("updates: the catalog key cannot be read")

// maxPublishFiles bounds the directory Publish reads: a node fetches at most two files of a data kind (CheckNodeFiles).
const maxPublishFiles = 16

// dataDays is the life of a data manifest (4.3).
const dataDays = 90

func classOrNone(k Kind) Class {
	c, _ := ClassOfKind(k)
	return c
}

func totalSize(files []*signv1.FileEntry) int64 {
	var n int64
	for _, f := range files {
		n += int64(f.Size)
	}
	return n
}

// copyDataFiles copies the regular files of dir (not manifest.json, so the directory of an active version can be signed again) into the
// staging directory and returns their entries sorted by path. The source is opened as one os.Root and each file with O_NOFOLLOW, so a
// link in a directory the importer wrote cannot name another file. The hash is of the bytes copied, so the manifest holds what the tree
// holds.
func copyDataFiles(dir string, br *os.Root, stg string) ([]*signv1.FileEntry, error) {
	src, err := openRoot(dir)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	d, err := openDir(src, ".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	infos, err := d.Readdir(maxPublishFiles + 1)
	if err != nil && len(infos) == 0 {
		return nil, errors.New("updates: the directory to publish is empty")
	}
	if len(infos) > maxPublishFiles {
		return nil, errors.New("updates: the directory to publish holds too many files")
	}
	var out []*signv1.FileEntry
	for _, fi := range infos {
		name := fi.Name()
		if name == manifest.ArchiveManifestName {
			continue
		}
		if !fi.Mode().IsRegular() {
			return nil, errors.New("updates: the directory to publish holds a file that is not regular")
		}
		f, err := src.OpenFile(name, os.O_RDONLY|openExtra, 0)
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > manifest.MaxFileSize {
			_ = f.Close()
			return nil, errors.New("updates: a file to publish is not a regular file within the size cap")
		}
		dst, err := createIn(br, stg, name)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(f, manifest.MaxFileSize+1))
		_ = f.Close()
		if cerr := dst.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		out = append(out, &signv1.FileEntry{Path: name, Sha256: h.Sum(nil), Size: uint64(n)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

var _ Publisher = (*Engine)(nil)

// ErrRootOfTrust marks, inside an ErrPublishRefused, the refusals that are about the panel's own root.json or its catalog key and not
// about the content: a root that cannot be read, or that does not name the catalog key (a rotation not yet installed). An importer treats
// them like ErrNoCatalogKey: the file is not at fault, so it is not marked failed for good (O8b-r1-4).
var ErrRootOfTrust = errors.New("updates: the root of trust does not allow this signature")

// PublishCode is the code of 6.6 a refused Publish leaves on a class. A root or a catalog grant that has ended is named as such: it stops
// every publish until the root is rotated, and `import_failed` would send the operator to look for a fault in the content.
func PublishCode(err error) Code {
	switch {
	case errors.Is(err, manifest.ErrRootExpired):
		return CodeRootExpired
	case errors.Is(err, manifest.ErrRoleExpired):
		return CodeGrantExpired
	}
	return CodeImportFailed
}

// publishCode says c is one of the codes PublishCode can answer: the ones that say "the signed bundle was not published" (SettleRepaired).
func publishCode(c Code) bool {
	return c == CodeImportFailed || c == CodeRootExpired || c == CodeGrantExpired
}
