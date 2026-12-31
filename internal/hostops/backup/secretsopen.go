package backup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// ErrSecretsObject is every refusal of a `secrets` object that is not well-formed. The text names no entry and no byte: an object that fails is
// a mistake to report, and what it holds is plain secrets.
var ErrSecretsObject = errors.New("backup: the secrets object is not a well-formed set")

// NewestSecretsLine is the newest `secrets` line of the chain, whatever the restore target is: key files are always the newest (9.6 step 4).
func NewestSecretsLine(lines []catalog.Line) (catalog.Line, bool) {
	var best catalog.Line
	for _, l := range lines {
		if l.Kind == catalog.KindSecrets && l.N > best.N {
			best = l
		}
	}
	return best, best.N != 0
}

// SecretsLinesNewestFirst is every `secrets` line, newest first: step 8 looks for a missing key line in the older sets in this order.
func SecretsLinesNewestFirst(lines []catalog.Line) []catalog.Line {
	var out []catalog.Line
	for _, l := range lines {
		if l.Kind == catalog.KindSecrets {
			out = append(out, l)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].N > out[j-1].N; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// OpenSecretsLine opens the object of one `secrets` line in memory (never a plain file), holds it to the hash of its line and reads it as a tar by the
// rules of 9.6 step 4: a link or a non-regular entry, a name that fails SecretsEntryOK, a duplicate, an entry over MaxSecretFile, more than
// MaxSecretFiles entries, or a byte string AGE-SECRET-KEY- refuses the whole object. The caller wipes the set.
func OpenSecretsLine(repo string, ids []age.Identity, line catalog.Line) (*restore.SecretsSet, error) {
	if line.Kind != catalog.KindSecrets {
		return nil, ErrSecretsObject
	}
	f, err := os.Open(repo + "/" + catalog.ObjectPath(line))
	if err != nil {
		return nil, fmt.Errorf("backup: the secrets object of line %d is not in the repository", line.N)
	}
	defer f.Close()
	// The ciphertext is hashed and held to its signed line before a byte of it is decrypted, so a changed or hostile object costs a read of the
	// file and no plain secret in memory (C1R-9). The object of a set that fits MaxSecretsPlain is a few kilobytes.
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 2*MaxSecretsPlain)); err != nil || hex.EncodeToString(h.Sum(nil)) != line.SHA256 {
		return nil, fmt.Errorf("backup: the secrets object of line %d does not match its line", line.N)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	plain := &wipingBuffer{limit: MaxSecretsPlain}
	defer plain.wipe()
	res, err := seal.Open(plain, f, ids, MaxSecretsPlain)
	if err != nil || res.CipherSHA256 != line.SHA256 {
		return nil, fmt.Errorf("backup: the secrets object of line %d does not open", line.N)
	}
	return readSecretsTar(plain.bytes())
}

// MaxSecretsPlain bounds the plain tar of a set: sixty-four times the biggest file the owner keeps there is far past any real set, and a set past
// it is refused at the backup (secretsList) as well, so a restore never meets one the backup made.
const MaxSecretsPlain = 64 << 20

// wipingBuffer is a bytes.Buffer that zeroes the array it leaves behind when it grows: a plain bytes.Buffer keeps the earlier arrays, which hold
// plain secrets, until the garbage collector reuses them. Writes past limit fail.
//
// What it holds is the whole decrypted set, so the slice sits behind two pointers, as in secret.Bytes and for the same reason: no
// verb over the buffer, or over a value that holds it, reaches the content. secret.Bytes itself cannot grow in place.
type wipingBuffer struct {
	p     **[]byte // nil until the first write and after wipe
	limit int
}

// bytes is the content itself, not a copy.
func (w *wipingBuffer) bytes() []byte {
	if w.p == nil {
		return nil
	}
	return **w.p
}

func (w *wipingBuffer) Write(p []byte) (int, error) {
	buf := w.bytes()
	if len(buf)+len(p) > w.limit {
		return 0, errors.New("backup: the secrets set is over its bounds")
	}
	if len(buf)+len(p) > cap(buf) {
		grown := make([]byte, len(buf), max(2*cap(buf), len(buf)+len(p), 4096))
		copy(grown, buf)
		clear(buf[:cap(buf)])
		buf = grown
	}
	buf = append(buf, p...)
	if w.p == nil {
		w.p = new(*[]byte)
		*w.p = new([]byte)
	}
	**w.p = buf
	return len(p), nil
}

func (w *wipingBuffer) wipe() {
	buf := w.bytes()
	clear(buf[:cap(buf)])
	w.p = nil
}

func wipe(b []byte) { clear(b) }

func readSecretsTar(plain []byte) (*restore.SecretsSet, error) {
	set := &restore.SecretsSet{Entries: map[string]secret.Bytes{}}
	tr := tar.NewReader(bytes.NewReader(plain))
	fail := func() (*restore.SecretsSet, error) {
		set.Wipe()
		return nil, ErrSecretsObject
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail()
		}
		if h.Typeflag != tar.TypeReg || !SecretsEntryOK(h.Name) || h.Size < 0 || h.Size > MaxSecretFile || len(set.Entries) >= MaxSecretFiles {
			return fail()
		}
		if _, dup := set.Entries[h.Name]; dup {
			return fail()
		}
		b := make([]byte, h.Size)
		if _, err := io.ReadFull(tr, b); err != nil && h.Size > 0 || bytes.Contains(b, identityMarker()) {
			clear(b)
			return fail()
		}
		set.Entries[h.Name] = secret.TakeBytes(b)
	}
	if rel, ok := set.Entries[releaseEntry]; ok {
		set.Release = strings.TrimSpace(string(rel.Reveal()))
		delete(set.Entries, releaseEntry)
	}
	return set, nil
}

// OpenNewestSecrets opens the newest verified `secrets` object of the catalog.
func OpenNewestSecrets(repo string, ids []age.Identity, lines []catalog.Line) (*restore.SecretsSet, catalog.Line, error) {
	l, ok := NewestSecretsLine(lines)
	if !ok {
		return nil, l, errors.New("backup: the catalog has no secrets object")
	}
	set, err := OpenSecretsLine(repo, ids, l)
	return set, l, err
}
