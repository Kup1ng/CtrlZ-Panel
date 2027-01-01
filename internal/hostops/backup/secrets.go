package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The `secrets` set (p7-admin-ops 9.2): what a new server needs besides the database, so that a base alone holds only the ciphertext of
// the sealed columns. It is a tar of the files below, zstd and age like every object, written by the `wal` run within five minutes of a
// changed hash and by the nightly run once a week.
//
//	secrets/<name>   /srv/ctrlz/secrets, every regular file but kek_root (it stays with the owner's offline media, 9.3)
//	compose.env      /etc/ctrlz/compose.env
//	trust/<path>     /etc/ctrlz/trust, root.json, roots/ and the keys of the trust zone
//	backup/<name>    /etc/ctrlz/backup: recipients.txt and sign.key (the catalog key, so a new server carries on the chain, 9.4)
//	RELEASE          the name of the release in use
//
// The list of names and sizes is the one the restore reads back (9.6 step 4): the tar is read by exactly these names, regular files only.
const (
	secretsPrefix = "secrets/"
	trustPrefix   = "trust/"
	backupPrefix  = "backup/"
	composeEntry  = "compose.env"
	releaseEntry  = "RELEASE"

	// MaxSecretFile and MaxSecretFiles bound a set: a directory that grew beyond them is a mistake to report, never a reason to write a
	// huge object from a minute timer.
	MaxSecretFile  = 1 << 20
	MaxSecretFiles = 512
	maxSecretDepth = 4
)

// ErrSecretsTooBig is a set past its bounds.
var ErrSecretsTooBig = errors.New("backup: the secrets set is over its bounds")

// ErrIdentityOnServer is returned when a file that would go into the set holds an age identity. The server holds recipients only (9.3):
// a backup of an identity beside the objects it opens would end the custody the owner keeps off the server.
var ErrIdentityOnServer = errors.New("backup: a file of the secrets set holds an age identity; the identities belong on the owner's media, not on this server")

type secretFile struct {
	entry string // the name in the tar
	path  string
	size  int64
}

// secretsList names the files of the set in the order they are written. A link, a device, a pipe and a directory are skipped and
// counted: following a link from a directory the services may write would read whatever it points at as root.
func (p Paths) secretsList() (files []secretFile, skipped int, err error) {
	var total int64
	add := func(entry, path string, st fs.FileInfo) error {
		if st.Size() > MaxSecretFile {
			return fmt.Errorf("%w: %s is over %d bytes", ErrSecretsTooBig, filepath.Base(path), MaxSecretFile)
		}
		if len(files) >= MaxSecretFiles {
			return ErrSecretsTooBig
		}
		// The restore opens a set into at most MaxSecretsPlain bytes (secretsopen.go), tar headers included: a set the backup made must open.
		total += st.Size() + 1024
		if total > MaxSecretsPlain/2 {
			return ErrSecretsTooBig
		}
		files = append(files, secretFile{entry: entry, path: path, size: st.Size()})
		return nil
	}
	var walk func(root, prefix string, depth int, skip func(string) bool) error
	walk = func(root, prefix string, depth int, skip func(string) bool) error {
		ents, err := os.ReadDir(root)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		for _, ent := range ents { // ReadDir sorts by name
			name := ent.Name()
			full := filepath.Join(root, name)
			rel := prefix + name
			if skip != nil && skip(rel) {
				continue
			}
			st, err := os.Lstat(full)
			if err != nil {
				return err
			}
			switch {
			case st.Mode().IsRegular():
				if err := add(rel, full, st); err != nil {
					return err
				}
			case st.IsDir() && depth < maxSecretDepth:
				if err := walk(full, rel+"/", depth+1, skip); err != nil {
					return err
				}
			default:
				skipped++
			}
		}
		return nil
	}
	if p.SecretsDir != "" {
		if err := walk(p.SecretsDir, secretsPrefix, 0, func(rel string) bool { return rel == secretsPrefix+"kek_root" }); err != nil {
			return nil, 0, err
		}
	}
	if p.ComposeEnv != "" {
		if st, err := os.Lstat(p.ComposeEnv); err == nil && st.Mode().IsRegular() {
			if err := add(composeEntry, p.ComposeEnv, st); err != nil {
				return nil, 0, err
			}
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, 0, err
		}
	}
	if p.TrustDir != "" {
		if err := walk(p.TrustDir, trustPrefix, 0, nil); err != nil {
			return nil, 0, err
		}
	}
	if err := walk(p.Conf, backupPrefix, 0, nil); err != nil {
		return nil, 0, err
	}
	return files, skipped, nil
}

// SecretsHash is the hash that says whether the set changed: over the names, sizes and contents, and the release, in tar order. It is
// computed from the files, so a file that was rewritten with the same bytes is no change.
func (e *Env) secretsHash(files []secretFile, release string) (string, error) {
	h := sha256.New()
	for _, f := range files {
		b, err := readSmall(f.path, MaxSecretFile)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(h, "%s %d %x\n", f.entry, len(b), sum)
	}
	fmt.Fprintf(h, "release %s\n", release)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SecretsReport is what a secrets run did.
type SecretsReport struct {
	Written bool
	Object  string
	Size    int64
	Files   int
	Skipped int
	Hash    string
	Reason  string // "changed", "weekly", "forced" or "" when nothing was written
}

// SecretsEvery is how long an unchanged set may go without a new object (9.2: weekly).
const SecretsEvery = 7 * 24 * time.Hour

// SecretsRun writes the set when its hash changed, when none was written for a week, or when force is set. It does everything inside one
// catalog transaction: the object is a few kilobytes, and one lock for the whole read-decide-write keeps the `wal` run and the nightly
// run from writing the same name twice (a set's name is its second and a counter).
func (e *Env) SecretsRun(ctx context.Context, force bool) (SecretsReport, error) {
	var rep SecretsReport
	w, err := e.writer()
	if err != nil {
		return rep, err
	}
	rc, err := e.loadRecipients()
	if err != nil {
		return rep, err
	}
	files, skipped, err := e.Paths.secretsList()
	if err != nil {
		return rep, err
	}
	rep.Files, rep.Skipped = len(files), skipped
	release := "unknown"
	if e.Release != nil {
		if r := e.Release(); versionRe.MatchString(r) {
			release = r
		}
	}
	hash, err := e.secretsHash(files, release)
	if err != nil {
		return rep, err
	}
	rep.Hash = hash
	statePath := filepath.Join(e.Paths.Ops, "secrets.hash")
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		lines, err := tx.Lines()
		if err != nil {
			return err
		}
		var last time.Time // of the set written last: one dated ahead by a wrong clock must not put the weekly set off until that date
		for _, l := range lines {
			if l.Kind == catalog.KindSecrets {
				last = l.At()
			}
		}
		old, _ := readSmall(statePath, 128)
		switch {
		case force:
			rep.Reason = "forced"
		case strings.TrimSpace(string(old)) != hash:
			rep.Reason = "changed"
		case last.IsZero() || e.Now().Sub(last) >= SecretsEvery || last.After(e.Now().Add(holdFuture)):
			rep.Reason = "weekly"
		default:
			return nil
		}
		// The identities check reads the files once more, here, so the file that is hashed and the file that is checked are one read.
		now := e.Now().UTC()
		n := 1
		obj := setName(catalog.KindSecrets, now, n)
		for {
			if _, err := os.Lstat(filepath.Join(e.Paths.Repo, "secrets", obj)); errors.Is(err, os.ErrNotExist) {
				break
			}
			n++
			obj = setName(catalog.KindSecrets, now, n)
		}
		res, err := e.stageStream("secrets/"+obj, rc, func(sw io.Writer) error { return writeSecretsTar(sw, files, release, now) })
		if err != nil {
			return err
		}
		defer res.discard()
		sys, err := e.sysID(ctx, tx)
		if err != nil {
			return err
		}
		if err := res.publish(); err != nil {
			return err
		}
		// A failed Append keeps the object when its line reached the disk (appendOrDrop, P7B64-r1-1).
		if err := appendOrDrop(tx, catalog.Line{Kind: catalog.KindSecrets, Name: obj, Size: res.CipherSize, SHA256: res.CipherSHA256, SysID: sys, Rcpt: rc.Hash}); err != nil {
			return err
		}
		rep.Written, rep.Object, rep.Size = true, obj, res.CipherSize
		return nil
	})
	if err != nil || !rep.Written {
		return rep, err
	}
	// The hash is kept after the line, so a crash between the two writes the set again and never skips a change.
	_ = os.MkdirAll(e.Paths.Ops, 0o700)
	return rep, writeFileAtomic(statePath, []byte(hash+"\n"), 0o600)
}

// identityMarker is a function and not a variable: a package-level slice is mutable state (rule no-package-level-mutable-state).
func identityMarker() []byte { return []byte("AGE-SECRET-KEY-") }

func writeSecretsTar(w io.Writer, files []secretFile, release string, at time.Time) error {
	tw := tar.NewWriter(w)
	put := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: at, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	for _, f := range files {
		b, err := readSmall(f.path, MaxSecretFile)
		if err != nil {
			return err
		}
		// recipients.txt is refused by its own parser when it holds a secret key; the other files are judged here, and the error names
		// the entry and never a byte of it.
		if bytes.Contains(b, identityMarker()) {
			return fmt.Errorf("%w (%s)", ErrIdentityOnServer, f.entry)
		}
		if err := put(f.entry, b); err != nil {
			return err
		}
	}
	if err := put(releaseEntry, []byte(release+"\n")); err != nil {
		return err
	}
	return tw.Close()
}

// SecretsEntryOK is the grammar of a name in a secrets tar, the rule the restore reads the set by (9.6 step 4): one of the five prefixes,
// no dot-dot, no absolute path, no backslash, at most 4 levels. A name that fails it is left out and printed, never extracted.
func SecretsEntryOK(name string) bool {
	if name == composeEntry || name == releaseEntry {
		return true
	}
	if strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name || len(name) > 200 {
		return false
	}
	for _, p := range []string{secretsPrefix, trustPrefix, backupPrefix} {
		if strings.HasPrefix(name, p) && len(name) > len(p) && strings.Count(name, "/") <= maxSecretDepth+1 {
			return true
		}
	}
	return false
}

// ListSecrets reads the names and sizes of a plain secrets tar: what a restore prints before it extracts anything.
func ListSecrets(r io.Reader) ([]string, error) {
	tr := tar.NewReader(r)
	var out []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			sort.Strings(out)
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg || !SecretsEntryOK(h.Name) {
			return nil, fmt.Errorf("backup: the secrets set holds an entry that is not a plain file of the set")
		}
		out = append(out, fmt.Sprintf("%s %d", h.Name, h.Size))
	}
}
