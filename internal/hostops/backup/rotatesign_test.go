package backup

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

func TestRotateSignChainsTheNewKeyUnderTheOldOne(t *testing.T) {
	r := secretsRig(t)
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	oldSigner, err := r.env.loadSigner()
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.env.RotateSign(testCtx())
	if err != nil || res.Resumed {
		t.Fatalf("%+v %v", res, err)
	}
	// The key line is the old key's last word, the secrets set that follows (sign.key is in it) is the new key's first, and the file of the
	// pending key is gone.
	ls := r.lines()
	last := ls[len(ls)-2]
	if last.Kind != catalog.KindKey || ls[len(ls)-1].Kind != catalog.KindSecrets {
		t.Fatalf("the last two lines are %q and %q", last.Kind, ls[len(ls)-1].Kind)
	}
	if _, err := os.Stat(r.env.Paths.signKeyNext()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sign.key.next stays: %v", err)
	}
	newSigner, err := r.env.loadSigner()
	if err != nil || newSigner.PublicBase64() != last.NewKey || newSigner.PublicBase64() == oldSigner.PublicBase64() {
		t.Fatalf("sign.key was not replaced by the key the line names: %v", err)
	}
	// A new key signs the lines after it (the secrets set is what the command's caller runs next), and the chain verifies under both halves.
	if _, err := r.env.SecretsRun(testCtx(), true); err != nil {
		t.Fatal(err)
	}
	keys, err := catalog.ParseVerifyKeys([]byte(res.VerifyPub))
	if err != nil || len(keys) != 2 || !keys[0].Equal(oldSigner.Public()) || !keys[1].Equal(newSigner.Public()) {
		t.Fatalf("verify.pub %q: %v", res.VerifyPub, err)
	}
	if rep, err := r.env.Verify(testCtx(), keys, nil, true); err != nil || !rep.OK() {
		t.Fatalf("the chain across the rotation: %v %+v", err, rep.Problems)
	}
	// The owner's old verify.pub (the old half alone) still follows the key line to the end, which is the rule of 9.4; the new half alone
	// cannot open a chain whose first lines the old key signed.
	if rep, err := r.env.Verify(testCtx(), keys[:1], nil, true); err != nil || !rep.OK() {
		t.Fatalf("the old half alone: %v %+v", err, rep.Problems)
	}
	if _, err := r.env.Verify(testCtx(), keys[1:], nil, true); err == nil {
		t.Fatal("the new half alone opened a chain it did not sign")
	}
	local, err := r.env.LocalKeys()
	if err != nil || len(local) != 2 {
		t.Fatalf("local keys %d: %v", len(local), err)
	}
	// A second rotation keeps all three halves, oldest first.
	res2, err := r.env.RotateSign(testCtx())
	if err != nil || strings.Count(res2.VerifyPub, "\n") != 3 || !strings.HasPrefix(res2.VerifyPub, strings.SplitAfter(res.VerifyPub, "\n")[0]) {
		t.Fatalf("%q %v", res2.VerifyPub, err)
	}
}

func TestRotateSignNeedsAChainAndDropsAStalePendingKey(t *testing.T) {
	r := secretsRig(t)
	var noted int
	r.env.Note = func(context.Context, string, map[string]string) error { noted++; return nil }
	if _, err := r.env.RotateSign(testCtx()); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty catalog: %v", err)
	}
	// Mutation: the audit note is written before the refusal.
	if noted != 0 {
		t.Fatalf("a refused rotation wrote %d audit notes", noted)
	}
	r.env.Note = nil
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	// A pending key that no line names was left by a run that died before its key line: it is replaced, not trusted.
	stale, err := catalog.GenerateKey(randReader{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.env.Paths.signKeyNext(), stale.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := r.env.RotateSign(testCtx())
	if err != nil || res.Resumed {
		t.Fatalf("%+v %v", res, err)
	}
	now, _ := r.env.loadSigner()
	if now.PublicBase64() == stale.PublicBase64() {
		t.Fatal("the stale pending key became the signing key")
	}
}

func TestRotateSignFinishesTheRenameOfARunThatDiedAfterItsLine(t *testing.T) {
	r := secretsRig(t)
	if _, err := r.env.SecretsRun(testCtx(), false); err != nil {
		t.Fatal(err)
	}
	next, err := catalog.GenerateKey(randReader{})
	if err != nil {
		t.Fatal(err)
	}
	// The state the crash leaves: the key line is in the catalog (signed by the live key), sign.key.next holds the key it names.
	w, err := r.env.writer()
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Update(testCtx(), func(tx *catalog.Tx) error {
		last, _, _ := tx.Last()
		_, err := tx.Append(catalog.Line{Kind: catalog.KindKey, NewKey: next.PublicBase64(), SysID: last.SysID})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.env.Paths.signKeyNext(), next.Text(), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := r.env.RotateSign(testCtx())
	if err != nil || !res.Resumed {
		t.Fatalf("%+v %v", res, err)
	}
	now, err := r.env.loadSigner()
	if err != nil || now.PublicBase64() != next.PublicBase64() {
		t.Fatalf("the rename was not finished: %v", err)
	}
	// No second key line was written for the resumed run.
	n := 0
	for _, l := range r.lines() {
		if l.Kind == catalog.KindKey {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d key lines", n)
	}
}
