package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// Keygen is `ctrlz backup keygen --out-dir DIR` (9.3). It runs on the offline machine and refuses where a Compose environment file
// or a Docker socket exists, so a key is never made on the server. It writes two age hybrid identities, one file each (0600, never
// replaced), and their public recipients to recipients.txt; nothing is printed but the file names. refuseIfExists lists the paths
// whose presence means this is a server.
func Keygen(outDir string, refuseIfExists []string) (files []string, err error) {
	for _, p := range refuseIfExists {
		if _, err := os.Lstat(p); err == nil {
			return nil, errors.New("backup: this looks like a server (a Compose environment file or a Docker socket exists); make the keys on the offline machine")
		}
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, err
	}
	var recips strings.Builder
	recips.WriteString("# public recipients of the Ctrl Z backups; the identities are kept by the owner, on two media, apart\n")
	for i := 1; i <= 2; i++ {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return nil, err
		}
		name := fmt.Sprintf("identity-%d.txt", i)
		if err := writeNew(filepath.Join(outDir, name), []byte(id.String()+"\n"), 0o600); err != nil {
			return nil, err
		}
		recips.WriteString(id.Recipient().String() + "\n")
		files = append(files, name)
	}
	if err := writeNew(filepath.Join(outDir, "recipients.txt"), []byte(recips.String()), 0o644); err != nil {
		return nil, err
	}
	return append(files, "recipients.txt"), nil
}

// writeNew writes a file that must not exist, fsynced. A failed write or sync removes the file again: an exclusive create that leaves a
// torn file behind would block the retry, and for sign.key.next it would be read by every writer (P7B6-r2-1).
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	// The name has to survive a power loss as well as the bytes: RotateSign appends the key line that names sign.key.next right after this
	// returns, and a line that names a file the disk forgot cannot be signed after (P7B6-r3-2).
	syncDir(filepath.Dir(path))
	return nil
}

// InitResult is what `backup init` prints: the public half of the catalog key, which the owner keeps with the identities as verify.pub.
type InitResult struct {
	VerifyPub string
	Created   []string
}

// Init is `ctrlz backup init --recipients FILE` (9.1): the repository directories, the catalog key, recipients.txt. gid is the group
// ctrlz-pull (the repository directory takes it, setgid, so a file made below it has it); -1 leaves the group alone. It refuses an
// existing key: `backup init --new` is the command for a repository that must start again (9.4), and replaces nothing here.
func (e *Env) Init(ctx context.Context, recipients []byte, gid int) (InitResult, error) {
	var res InitResult
	if _, err := seal.ParseRecipients(recipients); err != nil {
		return res, err
	}
	if e.ReinitOpen() {
		return res, ErrReinitOpen
	}
	for _, d := range []struct {
		p string
		m os.FileMode
	}{{e.Paths.Ops, 0o700}, {e.Paths.Conf, 0o700}, {e.Paths.Repo, 0o750}} {
		if err := os.MkdirAll(d.p, d.m); err != nil {
			return res, err
		}
		if err := os.Chmod(d.p, d.m); err != nil {
			return res, err
		}
	}
	for _, d := range []string{"base", "wal", "clickhouse", "secrets"} {
		p := filepath.Join(e.Paths.Repo, d)
		if err := os.MkdirAll(p, 0o750); err != nil {
			return res, err
		}
		res.Created = append(res.Created, d+"/")
	}
	if gid >= 0 {
		if err := ShareRepo(e.Paths.Repo, gid); err != nil {
			return res, err
		}
	}
	// recipients.txt is placed before the key is made. The owner may have put the very file at its place (the path the spec names) and
	// pointed --recipients at it, so a file that holds the same bytes is the file; one that differs is for `backup recipients`. Doing the
	// key last means a failure here never leaves a key whose public half was not printed (P7A5-r1-19).
	if have, err := os.ReadFile(e.Paths.recipients()); err == nil {
		if !bytes.Equal(have, recipients) {
			return res, errors.New("backup: recipients.txt exists and differs from the file given; `backup recipients FILE` replaces it")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := writeNew(e.Paths.recipients(), recipients, 0o644); err != nil {
			return res, err
		}
		res.Created = append(res.Created, "recipients.txt")
	} else {
		return res, err
	}
	signer, err := e.initSigner()
	if err != nil {
		return res, err
	}
	if signer.fresh {
		res.Created = append(res.Created, "sign.key")
	}
	rc, _ := seal.ParseRecipients(recipients)
	if err := writeFileAtomic(filepath.Join(e.Paths.Ops, "recipients.hash"), []byte(rc.Hash+"\n"), 0o600); err != nil {
		return res, err
	}
	res.VerifyPub = signer.PublicText()
	return res, nil
}

type initKey struct {
	*catalog.Signer
	fresh bool
}

// initSigner makes the catalog key, or reads the one a run of init that did not finish left. A key with no line in the repository has
// signed nothing, and its public half is not a secret, so it is read and printed again; a key that already signs a chain is refused,
// because `backup init --new` is what starts a repository again (9.4).
func (e *Env) initSigner() (initKey, error) {
	text, err := os.ReadFile(e.Paths.signKey())
	if errors.Is(err, os.ErrNotExist) {
		// A repository that lost its key cannot be added to: a line signed by a new key is one that no verify.pub leads to, and the chain would
		// stop verifying there.
		if held, herr := e.hasCatalog(); herr != nil {
			return initKey{}, herr
		} else if held {
			return initKey{}, errors.New("backup: the repository holds a catalog and this server has no key for it; `backup init --new` starts a repository again")
		}
		s, err := catalog.GenerateKey(randReader{})
		if err != nil {
			return initKey{}, err
		}
		if err := writeNew(e.Paths.signKey(), s.Text(), 0o600); err != nil {
			return initKey{}, err
		}
		return initKey{Signer: s, fresh: true}, nil
	}
	if err != nil {
		return initKey{}, err
	}
	if held, err := e.hasCatalog(); err != nil {
		return initKey{}, err
	} else if held {
		return initKey{}, errors.New("backup: the repository has a catalog key and a catalog already; `backup init --new` starts a repository again")
	}
	s, err := catalog.ParseSigner(text)
	if err != nil {
		return initKey{}, err
	}
	return initKey{Signer: s}, nil
}

// hasCatalog reports a repository that holds at least one line.
func (e *Env) hasCatalog() (bool, error) {
	files, err := catalog.ReadFiles(e.Paths.Repo)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, f := range files {
		if len(f) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// SetRecipients is `ctrlz backup recipients FILE`: the new file replaces recipients.txt after it parses. The next wal run notes the
// change with both fingerprints (9.3).
func (e *Env) SetRecipients(recipients []byte) error {
	if _, err := seal.ParseRecipients(recipients); err != nil {
		return err
	}
	return writeFileAtomic(e.Paths.recipients(), recipients, 0o644)
}

// AuthorizedKeyLine is the one line of the pull account's authorized_keys (9.5): restrict, from the machine's address only, the
// forced command. The key text is judged: one key of one of the types ssh-keygen makes, no options, no space but the two between
// its fields.
func AuthorizedKeyLine(from, key, gate string) (string, error) {
	if !fromOK(from) {
		return "", errors.New("backup: --from is not an address or a prefix")
	}
	f := strings.Fields(strings.TrimSpace(key))
	if len(f) < 2 || len(f) > 3 || !(f[0] == "ssh-ed25519" || f[0] == "ecdsa-sha2-nistp256" || f[0] == "ssh-rsa") {
		return "", errors.New("backup: the key is not one ssh public key")
	}
	for _, c := range f[1] {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return "", errors.New("backup: the key is not one ssh public key")
		}
	}
	if strings.ContainsAny(gate, "\"\n\\") || gate == "" {
		return "", errors.New("backup: the gate path is not usable")
	}
	return fmt.Sprintf("restrict,from=\"%s\",command=\"%s\" %s %s", from, gate, f[0], f[1]), nil
}

func fromOK(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '.' || c == ':' || c == '/') {
			return false
		}
	}
	return true
}
