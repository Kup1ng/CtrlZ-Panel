package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// `ctrlz rotate backup-sign` (p7-admin-ops 9.4): a new catalog key, introduced by a `key` line that the old key signs, so a check that
// trusts the old half follows the chain across the change and a check with only the new half starts after it.
//
// The order is what makes a crash harmless. The new key is written beside the live one first (sign.key.next), then the key line is
// appended under the catalog lock, then verify.pub gets both halves, and last the new key is renamed over the live one. Dying after the
// line and before the rename leaves a chain whose next line must be signed by the new key while sign.key still holds the old one. Every
// writer of the catalog closes that state itself: Env.writer gives the catalog.Writer a Resolve step that runs inside the lock and
// finishes the rotation (verify.pub, then the rename) when sign.key.next is named by a key line, so no run ever signs with a retired key,
// whether it started before the rotation or after the crash.

func (p Paths) signKeyNext() string { return p.signKey() + ".next" }

// VerifyPubFile is this host's own copy of every public half it has signed with, oldest first. The owner's offline copy is the one
// that finds a compromise; this one lets the nightly self-check follow the chain over a rotation (LocalKeys).
func (p Paths) VerifyPubFile() string { return filepath.Join(p.Conf, "verify.pub") }

// RotateResult is what the command prints: every public half, for the owner's offline verify.pub.
type RotateResult struct {
	VerifyPub string
	Resumed   bool
	// SecretsErr is the failure of the secrets set that follows (sign.key is part of it). The rotation itself is done, and the minute
	// timer writes the set when its hash changed, so this is a warning for the screen and not a failure of the command.
	SecretsErr error
}

// settled says that settleSigner finished a rotation whose key line was already in the catalog.
type settled struct {
	done      bool
	verifyPub string
}

// settleSigner is the Resolve step of every catalog writer of this host. It runs inside the catalog lock, so it cannot meet a rotation
// half way: it returns the key the chain's end needs. When sign.key.next is named by a key line, the rotation died (or is being resumed)
// after its line, and the step finishes it: verify.pub first, so a crash between the two leaves nothing a second run cannot repeat, then
// the rename. A sign.key.next that no key line names, or that is torn, is left alone here (RotateSign removes it): it is not a key the chain asks for, and
// a writer must never delete a private key on a guess.
func (e *Env) settleSigner(tx *catalog.Tx) (*catalog.Signer, settled, error) {
	s, st, err := e.settleStep(tx)
	if err != nil || st.done {
		return s, st, err
	}
	// Every way out of the step that keeps the live key must agree with the chain's end (P7B6-r3-2).
	if err := checkKeyInForce(tx, s); err != nil {
		return nil, st, err
	}
	return s, st, nil
}

// checkKeyInForce refuses a signer that the chain's end does not accept. When the newest line of the catalog is a key line, the next line
// must be signed by the key it names, and signing with the retired one would give a line that no check follows, with no error at the
// writer: the runs would report success while every later object fails `backup verify` and a restore. That state is a rotation that died
// after its key line and lost sign.key.next (a directory entry that did not reach the disk, a full disk, a file cleaned up by hand). The
// key line is the last line exactly then, since every writer comes through this step and refuses to append, so the last line is all it
// needs to read (a scan of the whole catalog on every minute run would cost more than it buys). A torn file that no line names is not
// this case and stays harmless (P7B6-r2-1).
func checkKeyInForce(tx *catalog.Tx, cur *catalog.Signer) error {
	last, _, have := tx.Last()
	if !have || last.Kind != catalog.KindKey || last.NewKey == cur.PublicBase64() {
		return nil
	}
	return fmt.Errorf("backup: the newest key line of the catalog names the key %s, but this host holds no usable file for it (sign.key.next is missing or torn, and sign.key is the retired key): no line is written, because a line signed by the retired key would not verify. Restore the file sign.key.next whose public half is that key", last.NewKey)
}

// settleStep is the part of settleSigner that finishes a named rotation or hands back the live key.
func (e *Env) settleStep(tx *catalog.Tx) (*catalog.Signer, settled, error) {
	var st settled
	cur, err := e.loadSigner()
	if err != nil {
		return nil, st, err
	}
	b, err := readSmall(e.Paths.signKeyNext(), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return cur, st, nil
	}
	// A file that is too big or does not parse is a torn write of RotateSign (a crash or a full disk between the exclusive create and the
	// end of the write), and no key line can name it: the line is appended only after the file was written and synced. It is unnamed, so it
	// is left alone here and RotateSign removes it; failing here would stop every catalog writer, and the command that repairs it, with a
	// message that does not name the file (P7B6-r2-1).
	if errors.Is(err, errOverCap) {
		return cur, st, nil
	}
	if err != nil {
		return nil, st, err
	}
	next, err := catalog.ParseSigner(b)
	if err != nil {
		return cur, st, nil
	}
	if cur.PublicBase64() == next.PublicBase64() {
		// Cannot come from this code (the rename removes the file); a copy that was put there by hand is not a pending rotation.
		return cur, st, nil
	}
	lines, err := tx.Lines()
	if err != nil {
		return nil, st, err
	}
	named := false
	for _, l := range lines {
		if l.Kind == catalog.KindKey && l.NewKey == next.PublicBase64() {
			named = true
			break
		}
	}
	if !named {
		return cur, st, nil
	}
	if st.verifyPub, err = e.recordVerifyPub(cur, next); err != nil {
		return nil, st, err
	}
	if err := os.Rename(e.Paths.signKeyNext(), e.Paths.signKey()); err != nil {
		return nil, st, err
	}
	st.done = true
	return next, st, nil
}

// RotateSign makes the new key, writes the key line and puts the key in place. The caller runs `secrets` afterwards, since sign.key is
// part of that set.
func (e *Env) RotateSign(ctx context.Context) (RotateResult, error) {
	var res RotateResult
	w, err := e.writer()
	if err != nil {
		return res, err
	}
	// An empty catalog is refused before the audit note, so that a run that rotates nothing leaves no row that says a key was replaced.
	empty := errors.New("backup: the catalog is empty; nothing has been signed, so there is nothing to rotate (`backup init` makes the first key)")
	if lines, err := e.recentLines(); err == nil && len(lines) == 0 {
		return res, empty
	}
	// The chained log first, and nothing changes when it cannot be written (rule console-state-change-is-audited, P7B6-r1-6): a key that
	// signs the backup catalog is replaced only with a row that says so. A run that resumes a half-done rotation writes the row again, which
	// only says the command was run.
	if e.Note != nil {
		if err := e.Note(ctx, "key.backup_rotated", nil); err != nil {
			return res, errors.New("backup: the audit note was not written, so the key was not rotated (is the admin container up?)")
		}
	}
	var st settled
	w.Resolve = func(tx *catalog.Tx) (*catalog.Signer, error) {
		s, got, err := e.settleSigner(tx)
		st = got
		return s, err
	}
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		last, _, have := tx.Last()
		if !have {
			return empty
		}
		if st.done {
			// A run that died after its key line: the writer's own step finished it, and a second key line would only make a second rotation.
			res.Resumed, res.VerifyPub = true, st.verifyPub
			return nil
		}
		// A pending key that no line names was left by a run that died before its key line: it is replaced, not trusted.
		if err := os.Remove(e.Paths.signKeyNext()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		old := w.Signer
		next, err := catalog.GenerateKey(randReader{})
		if err != nil {
			return err
		}
		if err := writeNew(e.Paths.signKeyNext(), next.Text(), 0o600); err != nil {
			return err
		}
		// sign.key.next stays when Append fails. The line is written before it is fsynced, so an error from the sync or the close can come
		// after the line reached the catalog, and then this file is the only copy of the key that line names: deleting it would stop every
		// writer for good (checkKeyInForce). settleStep handles both outcomes: a named key is put in place by the next writer, and a key
		// no line names is replaced by the next rotation (P7B6-r4-1).
		if _, err := tx.Append(catalog.Line{Kind: catalog.KindKey, NewKey: next.PublicBase64(), SysID: last.SysID}); err != nil {
			return err
		}
		if res.VerifyPub, err = e.recordVerifyPub(old, next); err != nil {
			return err
		}
		return os.Rename(e.Paths.signKeyNext(), e.Paths.signKey())
	})
	if err != nil {
		return res, err
	}
	// Outside the lock: the set takes it itself.
	res.SecretsErr = e.secretsStep(ctx)
	return res, nil
}

// recordVerifyPub adds the halves to the host's own verify.pub, the old one first when the file is new, and returns its text.
func (e *Env) recordVerifyPub(old, next *catalog.Signer) (string, error) {
	var keep []string
	have := map[string]bool{}
	if b, err := readSmall(e.Paths.VerifyPubFile(), 1<<16); err == nil {
		if _, err := catalog.ParseVerifyKeys(b); err != nil {
			return "", err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				keep = append(keep, l)
				have[l] = true
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	for _, s := range []*catalog.Signer{old, next} {
		if t := s.PublicText(); !have[t] {
			keep = append(keep, t)
			have[t] = true
		}
	}
	text := strings.Join(keep, "\n") + "\n"
	if err := writeFileAtomic(e.Paths.VerifyPubFile(), []byte(text), 0o644); err != nil {
		return "", err
	}
	return text, nil
}

// localVerifyKeys reads this host's verify.pub; ok is false when it has none.
func (e *Env) localVerifyKeys() (keys []ed25519.PublicKey, ok bool, err error) {
	b, err := readSmall(e.Paths.VerifyPubFile(), 1<<16)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	ks, err := catalog.ParseVerifyKeys(bytes.TrimSpace(b))
	if err != nil {
		return nil, false, err
	}
	return ks, true, nil
}
