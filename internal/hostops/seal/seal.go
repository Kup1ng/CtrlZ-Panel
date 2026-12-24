// Package seal is the one encryption of every backup object (p7-admin-ops 9.3): the plain bytes are compressed with zstd and
// then encrypted with age to every recipient of /etc/ctrlz/backup/recipients.txt. The server holds recipients and never an
// identity, so a stolen repository or off-site copy opens nothing and a stolen server opens no old backup.
//
// The package touches no file and starts no program: it is a codec over readers and writers, so the host tool, the off-site
// pull and the restore all use the same code and a test needs no disk.
package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"strings"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// MaxRecipients bounds recipients.txt. The owner keeps two identities (9.3); a longer list is a mistake, since every object is
// encrypted to each one and a hybrid recipient is about 1.9 KB of header per object.
const MaxRecipients = 8

// ErrNoRecipient is returned where nothing may be written: a run with no valid recipient writes no object (9.3).
var ErrNoRecipient = errors.New("seal: no valid recipient")

// Recipients are the public keys the objects are encrypted to, and the hash of the file they came from, which every catalog
// line carries so a changed file shows in the chain (9.4).
type Recipients struct {
	list []age.Recipient
	// Hash is the hex SHA-256 of the file's bytes.
	Hash string
}

// ParseRecipients reads recipients.txt. A file with a secret key in it, a plugin recipient or no recipient at all is refused: the
// first because the server must hold no identity, the other two because they would write nothing the owner can open.
func ParseRecipients(text []byte) (*Recipients, error) {
	if len(text) > 1<<20 {
		return nil, errors.New("seal: recipients.txt is over 1 MiB")
	}
	// A secret key in this file would make every backup readable from the server. age's own error never repeats the line, and
	// neither does this one.
	if bytes.Contains(text, []byte("AGE-SECRET-KEY-")) {
		return nil, errors.New("seal: recipients.txt holds a secret key; it may hold public recipients only")
	}
	list, err := age.ParseRecipients(bytes.NewReader(text))
	if err != nil {
		return nil, fmt.Errorf("seal: recipients.txt does not parse: %w", err)
	}
	if len(list) == 0 {
		return nil, ErrNoRecipient
	}
	if len(list) > MaxRecipients {
		return nil, fmt.Errorf("seal: recipients.txt names more than %d recipients", MaxRecipients)
	}
	sum := sha256.Sum256(text)
	return &Recipients{list: list, Hash: hex.EncodeToString(sum[:])}, nil
}

// Len is the number of recipients.
func (r *Recipients) Len() int { return len(r.list) }

// Result is what a seal measured while it wrote: the catalog line needs the ciphertext's size and hash, and a WAL line the
// hash of the plain content (9.4).
type Result struct {
	PlainSHA256  string
	PlainSize    int64
	CipherSHA256 string
	CipherSize   int64
}

// Writer seals what is written to it: zstd, then age to every recipient, into dst. Close finishes the stream and returns the
// measures; a Writer that is not closed leaves a stream that no identity opens, so a caller that fails discards the file.
type Writer struct {
	cipher *meter
	aw     io.WriteCloser
	zw     *zstd.Encoder
	plain  *meter
}

// NewWriter starts a sealed stream into dst.
func NewWriter(dst io.Writer, r *Recipients) (*Writer, error) {
	if r == nil || len(r.list) == 0 {
		return nil, ErrNoRecipient
	}
	cipher := newMeter(dst)
	aw, err := age.Encrypt(cipher, r.list...)
	if err != nil {
		return nil, err
	}
	zw, err := zstd.NewWriter(aw, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	return &Writer{cipher: cipher, aw: aw, zw: zw, plain: newMeter(zw)}, nil
}

// Write adds plain bytes.
func (w *Writer) Write(p []byte) (int, error) { return w.plain.Write(p) }

// Close ends the stream.
func (w *Writer) Close() (Result, error) {
	zerr := w.zw.Close()
	aerr := w.aw.Close()
	if err := firstErr(zerr, aerr); err != nil {
		return Result{}, err
	}
	return Result{PlainSHA256: w.plain.sum(), PlainSize: w.plain.n, CipherSHA256: w.cipher.sum(), CipherSize: w.cipher.n}, nil
}

// Seal writes zstd(src) encrypted to every recipient into dst and returns the measures. dst is written in one pass and never
// read back, so a caller gives it a temporary file and renames it after the line is written (9.4).
func Seal(dst io.Writer, src io.Reader, r *Recipients) (Result, error) {
	w, err := NewWriter(dst, r)
	if err != nil {
		return Result{}, err
	}
	_, copyErr := io.Copy(w, src)
	// Close in order even after a copy error, so no goroutine of the encoder is left; the first error wins.
	res, cerr := w.Close()
	if err := firstErr(copyErr, cerr); err != nil {
		return Result{}, err
	}
	return res, nil
}

// Open reverses Seal: it decrypts src with the identities, decompresses it and writes at most max plain bytes into dst. A
// stream that is cut short, altered or larger than max is an error, never a short success: age authenticates every chunk and
// its last one, and the zstd frame must end where the stream does.
func Open(dst io.Writer, src io.Reader, ids []age.Identity, max int64) (Result, error) {
	if len(ids) == 0 {
		return Result{}, errors.New("seal: no identity")
	}
	cipher := newMeter(nil)
	ar, err := age.Decrypt(io.TeeReader(src, cipher), ids...)
	if err != nil {
		return Result{}, err
	}
	zr, err := zstd.NewReader(ar, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(1<<30))
	if err != nil {
		return Result{}, err
	}
	defer zr.Close()
	plain := newMeter(dst)
	n, err := io.Copy(plain, io.LimitReader(zr, max+1))
	if err != nil {
		return Result{}, err
	}
	if n > max {
		return Result{}, fmt.Errorf("seal: the object holds more than %d bytes", max)
	}
	// Read to the end of the ciphertext: age may leave bytes after its last chunk unread, and a tail nobody authenticated is a
	// sign of tampering.
	if _, err := io.Copy(io.Discard, ar); err != nil {
		return Result{}, err
	}
	if _, err := io.Copy(io.Discard, io.TeeReader(src, cipher)); err != nil {
		return Result{}, err
	}
	return Result{PlainSHA256: plain.sum(), PlainSize: plain.n, CipherSHA256: cipher.sum(), CipherSize: cipher.n}, nil
}

// Identities is the owner's age identities as a struct field holds them. An identity's own String method returns the secret key, and
// fmt calls it for every element of an exported []age.Identity field, so %v of such a struct printed the key that opens every backup.
// This type formats and logs as one fixed word. A bare []age.Identity, or one identity handed to fmt, still prints its key.
type Identities []age.Identity

// Format implements fmt.Formatter for every verb.
func (Identities) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(secret.Redacted)) }

// LogValue implements slog.LogValuer.
func (Identities) LogValue() slog.Value { return slog.StringValue(secret.Redacted) }

// ParseIdentities reads identity files (one per line, comments allowed). The identities live only in the memory of the
// process that restores, never in a file of the server (9.6 step 5).
func ParseIdentities(r io.Reader) ([]age.Identity, error) {
	ids, err := age.ParseIdentities(io.LimitReader(r, 1<<20))
	if err != nil {
		// age's error does not repeat the key; this one adds nothing to it either.
		return nil, fmt.Errorf("seal: the identity file does not parse: %w", err)
	}
	return ids, nil
}

// meter hashes and counts what passes through it, and forwards to w when there is one.
type meter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func newMeter(w io.Writer) *meter { return &meter{w: w, h: sha256.New()} }

func (m *meter) Write(p []byte) (int, error) {
	if m.w != nil {
		n, err := m.w.Write(p)
		m.h.Write(p[:n])
		m.n += int64(n)
		return n, err
	}
	m.h.Write(p)
	m.n += int64(len(p))
	return len(p), nil
}

func (m *meter) sum() string { return hex.EncodeToString(m.h.Sum(nil)) }

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// Fingerprint is the first 16 hex characters of a recipient hash, for screens and audit notes.
func Fingerprint(hash string) string {
	hash = strings.ToLower(hash)
	if len(hash) > 16 {
		return hash[:16]
	}
	return hash
}
