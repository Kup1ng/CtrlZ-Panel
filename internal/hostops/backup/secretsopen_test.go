package backup

import (
	"archive/tar"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// Tests of the opening of a `secrets` object (p7-admin-ops 9.6 step 4, 13.4 item 2). The bytes below are patterns, never real secrets, and a refusal
// must show none of them.

const markerValue = "MARKER-NOT-A-SECRET-0123456789"

type tarEntry struct {
	name string
	typ  byte
	body string
	link string
}

func buildTar(t *testing.T, ents []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range ents {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o600, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sealedSecrets writes tarBytes as the object of a `secrets` line of the rig's repository and returns the line.
func sealedSecrets(t *testing.T, r *rig, tarBytes []byte) catalog.Line {
	t.Helper()
	rc, err := seal.ParseRecipients(r.recips)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	res, err := seal.Seal(&out, bytes.NewReader(tarBytes), rc)
	if err != nil {
		t.Fatal(err)
	}
	l := catalog.Line{N: 7, Kind: catalog.KindSecrets, Name: "secrets-20261201T100000Z-1.zst.age", SHA256: res.CipherSHA256, Size: res.CipherSize}
	p := filepath.Join(r.env.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l)))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, out.Bytes(), 0o640); err != nil {
		t.Fatal(err)
	}
	return l
}

// TestSecretsObjectRefusedWhole: each structural fault refuses the whole object, and the text of the refusal holds no name and no byte. Mutation: dropping
// any rule of readSecretsTar (the Typeflag, SecretsEntryOK, the size, the count, the duplicate or the marker check) fails its row.
func TestSecretsObjectRefusedWhole(t *testing.T) {
	r := newRig(t)
	good := tarEntry{name: "secrets/pg_super", body: markerValue + "-good"}
	many := []tarEntry{good}
	for i := 0; i < MaxSecretFiles; i++ {
		many = append(many, tarEntry{name: "secrets/f" + strconv.Itoa(i), body: "x"})
	}
	for _, c := range []struct {
		name string
		ents []tarEntry
	}{
		{"a symlink", []tarEntry{good, {name: "secrets/link", typ: tar.TypeSymlink, link: "/etc/shadow"}}},
		{"a directory", []tarEntry{good, {name: "secrets/dir", typ: tar.TypeDir}}},
		{"a name that leaves the tree", []tarEntry{good, {name: "../x", body: "x"}}},
		{"an absolute name", []tarEntry{good, {name: "/etc/x", body: "x"}}},
		{"a name outside the grammar", []tarEntry{good, {name: "other/x", body: "x"}}},
		{"a duplicate", []tarEntry{good, {name: "secrets/pg_super", body: "again"}}},
		{"an entry over MaxSecretFile", []tarEntry{good, {name: "secrets/big", body: strings.Repeat("a", MaxSecretFile+1)}}},
		{"more than MaxSecretFiles entries", many},
		{"an age identity", []tarEntry{good, {name: "secrets/idfile", body: "x AGE-SECRET-KEY-1ABC y"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := sealedSecrets(t, r, buildTar(t, c.ents))
			set, err := OpenSecretsLine(r.env.Paths.Repo, r.ids, l)
			if set != nil || !errors.Is(err, ErrSecretsObject) {
				t.Fatalf("the object was accepted: %v %v", set != nil, err)
			}
			for _, bad := range []string{markerValue, "pg_super", "shadow", "AGE-SECRET"} {
				if strings.Contains(err.Error(), bad) {
					t.Fatalf("the refusal shows %q: %v", bad, err)
				}
			}
		})
	}
}

// TestSecretsObjectOpensWithNamesNotOnTheList: a well-formed set is read whole, with names the restore will leave out kept as entries (the placing,
// not the reading, decides), the RELEASE entry taken out into Release, and an empty file kept as an empty entry (spool_key_prev).
func TestSecretsObjectOpensAndKeepsEmptyEntries(t *testing.T) {
	r := newRig(t)
	l := sealedSecrets(t, r, buildTar(t, []tarEntry{
		{name: "secrets/pg_super", body: markerValue}, {name: "secrets/spool_key_prev"}, {name: "secrets/extra", body: "e"},
		{name: "secrets/kek_root", body: "r"}, {name: "RELEASE", body: "1.2.0\n"}, {name: "compose.env", body: "A=1\n"},
	}))
	set, err := OpenSecretsLine(r.env.Paths.Repo, r.ids, l)
	if err != nil {
		t.Fatal(err)
	}
	defer set.Wipe()
	if set.Release != "1.2.0" || string(set.Entries["secrets/pg_super"].Reveal()) != markerValue {
		t.Fatalf("release %q entries %d", set.Release, len(set.Entries))
	}
	if b, ok := set.Entries["secrets/spool_key_prev"]; !ok || b.Len() != 0 {
		t.Fatal("the empty file is not an empty entry")
	}
	if _, ok := set.Entries["RELEASE"]; ok {
		t.Fatal("RELEASE stayed an entry")
	}
}

// TestSecretsObjectChoiceHashAndIdentity: an object whose hash differs from its line is refused before it is decrypted, a wrong identity is refused, and
// the newest line is taken whatever the others say. Mutation: dropping the hash check fails the first row; taking the first line fails the choice.
func TestSecretsObjectChoiceHashAndIdentity(t *testing.T) {
	r := newRig(t)
	l := sealedSecrets(t, r, buildTar(t, []tarEntry{{name: "secrets/pg_super", body: markerValue}}))
	bad := l
	bad.SHA256 = strings.Repeat("0", 64)
	if set, err := OpenSecretsLine(r.env.Paths.Repo, r.ids, bad); set != nil || err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("a changed hash: %v", err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if set, err := OpenSecretsLine(r.env.Paths.Repo, []age.Identity{other}, l); set != nil || err == nil || strings.Contains(err.Error(), markerValue) {
		t.Fatalf("a wrong identity: %v", err)
	}
	older := l
	older.N = 3
	set, got, err := OpenNewestSecrets(r.env.Paths.Repo, r.ids, []catalog.Line{older, l, {N: 9, Kind: catalog.KindBase}})
	if err != nil || got.N != 7 {
		t.Fatalf("the newest secrets line is 7, got %d: %v", got.N, err)
	}
	set.Wipe()
	if _, _, err := OpenNewestSecrets(r.env.Paths.Repo, r.ids, []catalog.Line{{N: 1, Kind: catalog.KindBase}}); err == nil {
		t.Fatal("a catalog with no secrets line opened one")
	}
}

// TestWipingBufferBoundsAndWipes: the buffer that holds a plain set refuses a write past its limit and zeroes the array it leaves behind when it grows.
func TestWipingBufferBoundsAndWipes(t *testing.T) {
	w := &wipingBuffer{limit: 10000}
	if _, err := w.Write([]byte(strings.Repeat("a", 3000))); err != nil {
		t.Fatal(err)
	}
	first := w.bytes()[:cap(w.bytes())]
	if _, err := w.Write([]byte(strings.Repeat("b", 3000))); err != nil {
		t.Fatal(err)
	}
	for _, b := range first {
		if b != 0 {
			t.Fatal("the array left behind by the growth holds plain bytes")
		}
	}
	if _, err := w.Write([]byte(strings.Repeat("c", 5000))); err == nil {
		t.Fatal("a write past the limit was accepted")
	}
	held := w.bytes()
	w.wipe()
	for _, b := range held {
		if b != 0 {
			t.Fatal("wipe left bytes")
		}
	}
}

// The buffer holds the whole decrypted set, so no way of printing it may show a byte of it.
//
// Mutation: the buffer holding its slice as a plain []byte field again, or behind one pointer (%s then prints the text, %v the numbers).
func TestWipingBufferDoesNotPrintWhatItHolds(t *testing.T) {
	const canary = "CANARY-wiping-buffer-do-not-print"
	w := &wipingBuffer{limit: 1 << 16}
	// Two writes, the second past the first array, so what is judged is a buffer that has grown.
	for _, part := range []string{canary, strings.Repeat(canary, 200)} {
		if _, err := w.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	b := []byte(canary)
	forms := []string{canary, hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), strings.Trim(fmt.Sprint(b[:8]), "[]"), "0x43, 0x41, 0x4e"}
	clean := func(sink, got string) {
		t.Helper()
		for _, f := range forms {
			if strings.Contains(got, f) {
				t.Errorf("%s printed the content of the buffer", sink)
				return
			}
		}
	}
	for name, v := range map[string]any{"buffer": w, "value": *w, "held": struct{ w wipingBuffer }{*w}, "held pointer": struct{ w *wipingBuffer }{w}} {
		for c := 'a'; c <= 'z'; c++ {
			for _, verb := range []string{"%" + string(c), "%" + string(c-'a'+'A'), "%+" + string(c), "%#" + string(c)} {
				clean(verb+" of the "+name, fmt.Sprintf(verb, v))
			}
		}
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		clean("slog json of the "+name, j.String())
		clean("slog text of the "+name, x.String())
		if out, err := json.Marshal(v); err == nil {
			clean("json of the "+name, string(out))
		}
	}
}

// TestAnchorKeepsAForgedSecretsLineOut (9.4, 9.6 step 4, 13.4 item 2): a thief who holds sign.key appends a signed `secrets` line whose object is encrypted to the
// public recipients. Without --last the newest secrets object is the forged one; with --last at the owner's line the chain stops there, the newest object is the
// owner's, and the forged line is counted as ignored. Mutation: not passing the anchor to Verify makes the forged set the newest.
func TestAnchorKeepsAForgedSecretsLineOut(t *testing.T) {
	r := secretsRig(t)
	ctx := testCtx()
	if _, err := r.env.SecretsRun(ctx, true); err != nil {
		t.Fatal(err)
	}
	owner, ownerHash, ok := r.verify().Chain.Last()
	if !ok {
		t.Fatal("no line")
	}
	// The forged line: another compose.env and key, written by the same signer after the owner's anchor.
	if err := os.WriteFile(filepath.Join(r.env.Paths.SecretsDir, "pg_admin_password"), []byte("forged"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Minute)
	if _, err := r.env.SecretsRun(ctx, true); err != nil {
		t.Fatal(err)
	}
	read := func(anchor *catalog.Anchor) (string, int, catalog.Line) {
		rep, err := r.env.Verify(ctx, r.keys, anchor, true)
		if err != nil || !rep.OK() {
			t.Fatalf("%v %v", err, rep.Problems)
		}
		set, line, err := OpenNewestSecrets(r.env.Paths.Repo, r.ids, rep.Chain.Lines)
		if err != nil {
			t.Fatal(err)
		}
		defer set.Wipe()
		return string(set.Entries["secrets/pg_admin_password"].Reveal()), rep.Chain.Ignored, line
	}
	if got, _, _ := read(nil); got != "forged" {
		t.Fatalf("without the anchor the newest set holds %q", got)
	}
	anchor := &catalog.Anchor{N: owner.N, Hash: ownerHash}
	// On the compromised repository itself the forged object is named only by a line after the anchor: the chain is cut there, the object is counted as left
	// out and never read, and the check is not refused (C1R-SEC-r1-1, -2). An object that no line names at all is still a problem.
	rep, err := r.env.Verify(ctx, r.keys, anchor, true)
	if err != nil || !rep.OK() || rep.AfterAnchor == 0 {
		t.Fatalf("the forged object beside a cut chain: err %v, problems %v, left out %d", err, rep.Problems, rep.AfterAnchor)
	}
	if err := os.WriteFile(filepath.Join(r.env.Paths.Repo, "secrets", "secrets-20990101T000000Z-1.zst.age"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, err := r.env.Verify(ctx, r.keys, anchor, true); err != nil || rep.OK() {
		t.Fatalf("an object that no line names was not refused: %v", err)
	}
	if err := os.Remove(filepath.Join(r.env.Paths.Repo, "secrets", "secrets-20990101T000000Z-1.zst.age")); err != nil {
		t.Fatal(err)
	}
	got, ignored, line := read(anchor)
	if got != "pw1" || line.N != owner.N || ignored == 0 {
		t.Fatalf("with the anchor: set %q, line %d (owner %d), %d ignored", got, line.N, owner.N, ignored)
	}
}
