package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// `ctrlz rotate backup-sign` (p7-admin-ops 9.4): a new catalog key, introduced by a `key` line that the old key signs, so a check that
// trusts the old half follows the chain across the change and a check with only the new half starts after it.
//
// The order is what makes a crash harmless. The new key is written beside the live one first (sign.key.next), then the key line is
// appended under the catalog lock, and last the new key is renamed over the live one. Dying after the line and before the rename leaves
// a chain whose next line must be signed by the new key while sign.key still holds the old one. Running the command again finishes the
// rename (it finds sign.key.next naming the key of the last line). Until then a run of the minute timer would sign with the old key and
// break the chain's end, which the nightly check reports as a signature failure; the window is the microseconds between two system
// calls, and the open point for the next package is to have loadSigner finish the rename itself when it finds that state.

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

// RotateSign makes the new key, writes the key line and puts the key in place. The caller runs `secrets` afterwards, since sign.key is
// part of that set.
func (e *Env) RotateSign(ctx context.Context) (RotateResult, error) {
	var res RotateResult
	w, err := e.writer()
	if err != nil {
		return res, err
	}
	old := w.Signer
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		last, _, have := tx.Last()
		if !have {
			return errors.New("backup: the catalog is empty; nothing has been signed, so there is nothing to rotate (`backup init` makes the first key)")
		}
		next, resumed, err := e.pendingSigner(last)
		if err != nil {
			return err
		}
		res.Resumed = resumed
		if next == nil {
			if next, err = catalog.GenerateKey(randReader{}); err != nil {
				return err
			}
			if err := writeNew(e.Paths.signKeyNext(), next.Text(), 0o600); err != nil {
				return err
			}
			if _, err := tx.Append(catalog.Line{Kind: catalog.KindKey, NewKey: next.PublicBase64(), SysID: last.SysID}); err != nil {
				_ = os.Remove(e.Paths.signKeyNext())
				return err
			}
		}
		if err := os.Rename(e.Paths.signKeyNext(), e.Paths.signKey()); err != nil {
			return err
		}
		res.VerifyPub, err = e.recordVerifyPub(old, next)
		return err
	})
	if err != nil {
		return res, err
	}
	// Outside the lock: the set takes it itself.
	res.SecretsErr = e.secretsStep(ctx)
	return res, nil
}

// pendingSigner reads sign.key.next when a run died after its key line: it counts only when the last line of the catalog is the key
// line that names it. A file left by a run that died before its line is removed, so the command starts again clean.
func (e *Env) pendingSigner(last catalog.Line) (*catalog.Signer, bool, error) {
	b, err := readSmall(e.Paths.signKeyNext(), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	s, err := catalog.ParseSigner(b)
	if err != nil {
		return nil, false, err
	}
	if last.Kind == catalog.KindKey && last.NewKey == s.PublicBase64() {
		return s, true, nil
	}
	if err := os.Remove(e.Paths.signKeyNext()); err != nil {
		return nil, false, err
	}
	return nil, false, nil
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
