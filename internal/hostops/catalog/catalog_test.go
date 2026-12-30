package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const sysID = "7512345678901234567"

type mutexLock struct{ mu sync.Mutex }

func (m *mutexLock) Lock(context.Context) (func(), error) {
	m.mu.Lock()
	return m.mu.Unlock, nil
}

// signer is deterministic: Ed25519 signatures are, so a golden line is one text for ever.
func signer(t *testing.T, seed byte) *Signer {
	t.Helper()
	s, err := ParseSigner([]byte(privPrefix + b64(bytes.Repeat([]byte{seed}, ed25519.SeedSize)) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

type fixture struct {
	dir string
	w   *Writer
	now time.Time
	lk  *mutexLock
}

func newFixture(t *testing.T, s *Signer) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir(), now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), lk: &mutexLock{}}
	f.w = &Writer{Dir: f.dir, Signer: s, Lock: f.lk, Now: func() time.Time { return f.now }}
	return f
}

func baseLine(n int) Line {
	return Line{
		Kind: KindBase, Name: "base-20261201T100000Z-" + itoa(n) + ".zst.age", Size: 1234, SHA256: sum("base" + itoa(n)),
		SysID: sysID, Rcpt: sum("recipients"), Timeline: 1, StartLSN: "0/3000028", EndLSN: "0/3000100",
		StartTime: "2026-12-01T10:00:00Z", EndTime: "2026-12-01T10:00:09Z", PGVersion: "18.7", Migration: 138, Release: "1.0.0",
		Counts: &Counts{AdminUsers: 1, Plans: 3, Tenants: 5, Users: 6, AuditLog: 70},
	}
}

func walLine(seg string) Line {
	return Line{Kind: KindWAL, Name: seg + ".zst.age", Size: 99, SHA256: sum("wal" + seg), SysID: sysID, Rcpt: sum("recipients"), Timeline: 1, Plain: sum("plain" + seg)}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A golden line: the text and the signature of one line of each shape are fixed, so a change of the form (a field renamed, an
// order changed, a different escape) fails here and not on a repository that already holds the old form (13.3).
func TestGoldenLines(t *testing.T) {
	s := signer(t, 7)
	f := newFixture(t, s)
	l, err := f.w.Append(context.Background(), walLine("000000010000000000000003"))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := l.Marshal()
	const want = `{"n":1,"prev":"0000000000000000000000000000000000000000000000000000000000000000","kind":"wal","name":"000000010000000000000003.zst.age","size":99,"sha256":"GOLD1","time":"2026-12-01T10:00:00Z","sysid":"7512345678901234567","rcpt":"GOLD2","timeline":1,"plain":"GOLD3","sig":"GOLDSIG"}`
	exp := strings.NewReplacer("GOLD1", sum("wal000000010000000000000003"), "GOLD2", sum("recipients"), "GOLD3", sum("plain000000010000000000000003"), "GOLDSIG", goldSig).Replace(want)
	if string(text) != exp {
		t.Fatalf("the wal line changed:\n got %s\nwant %s", text, exp)
	}
	if h := Hash(text); h != goldHash {
		t.Fatalf("line hash %s", h)
	}
}

// The chain written by the writer verifies, across a month, with a restore value carried into the new file and every line
// numbered once.
func TestWriterChainAcrossMonths(t *testing.T) {
	s := signer(t, 1)
	f := newFixture(t, s)
	ctx := context.Background()
	mustAppend := func(l Line) Line {
		t.Helper()
		out, err := f.w.Append(ctx, l)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	mustAppend(baseLine(1))
	mustAppend(walLine("000000010000000000000004"))
	r := Line{Kind: KindRestore, SysID: sysID, Rcpt: sum("recipients"), Restore: &RestoreInfo{
		To: "2026-12-01T09:00:00Z", Flags: []string{"stale-facts"}, Timeline: 2, Parent: 1, ForkLSN: "0/5000000",
		StoppedAt: "2026-12-01T10:05:00Z", PromotedAt: "2026-12-01T10:06:00Z", HeadID: 70, CutHeadID: 90, CutHeadHash: sum("cut"),
	}}
	mustAppend(r)
	f.now = time.Date(2027, 1, 2, 0, 0, 5, 0, time.UTC)
	next := mustAppend(walLine("000000020000000000000001"))
	// The first line of January is the carried restore, then the line itself.
	files, err := ReadFiles(f.dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("files: %d %v", len(files), err)
	}
	pub := []ed25519.PublicKey{s.Public()}
	c, err := Verify(files, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	var carried *Line
	for i := range c.Lines {
		if c.Lines[i].Kind == KindRestore && c.Lines[i].Restore.Of != 0 {
			carried = &c.Lines[i]
		}
	}
	if carried == nil || carried.Restore.Of != 3 || carried.Restore.CutHeadID != 90 || carried.N != 4 || next.N != 5 {
		t.Fatalf("carried restore: %+v, next %d", carried, next.N)
	}
	// Verifying only the new file (the old one aged out) works when it starts at a line the key signed, and it still holds the restore.
	c2, err := Verify(files[1:], pub, nil)
	if err != nil || len(c2.Lines) != 2 || c2.Lines[0].Restore.Origin(c2.Lines[0].N) != 3 {
		t.Fatalf("aged chain: %v %+v", err, c2)
	}
	// A second month carries the carried copy, not a copy of a copy: one origin once.
	f.now = time.Date(2027, 2, 1, 0, 0, 5, 0, time.UTC)
	mustAppend(walLine("000000020000000000000002"))
	files, _ = ReadFiles(f.dir)
	c3, err := Verify(files, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range c3.Lines[len(c3.Lines)-2:] {
		if l.Kind == KindRestore {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("restore copies at the head of February: %d", n)
	}
}

// Concurrent writers (a wal run, a base run and a retention run) give a chain that verifies with every number once.
func TestWritersThatAppendAtOnce(t *testing.T) {
	s := signer(t, 2)
	f := newFixture(t, s)
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each goroutine has its own Writer over the same directory and lock, as three processes would.
			w := &Writer{Dir: f.dir, Signer: s, Lock: f.lk, Now: f.w.Now}
			seg := "00000001000000000000" + strings.ToUpper(hex.EncodeToString([]byte{0, byte(i)}))
			if _, err := w.Append(context.Background(), walLine(seg)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	files, _ := ReadFiles(f.dir)
	c, err := Verify(files, []ed25519.PublicKey{s.Public()}, nil)
	if err != nil || len(c.Lines) != 24 {
		t.Fatalf("chain of %d: %v", len(c.Lines), err)
	}
}

// A writer killed in a line leaves text without a newline: the reader ignores it, and the next writer cuts it first (9.1).
func TestTornLastLineIsCut(t *testing.T) {
	s := signer(t, 3)
	f := newFixture(t, s)
	ctx := context.Background()
	if _, err := f.w.Append(ctx, baseLine(1)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, FileName(f.now))
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString(`{"n":2,"prev":"abc","kind":"wal","na`)
	fh.Close()
	files, _ := ReadFiles(f.dir)
	c, err := Verify(files, []ed25519.PublicKey{s.Public()}, nil)
	if err != nil || !c.TornTail || len(c.Lines) != 1 {
		t.Fatalf("reader: %v %+v", err, c)
	}
	l, err := f.w.Append(ctx, walLine("000000010000000000000005"))
	if err != nil || l.N != 2 {
		t.Fatalf("writer: %v %+v", err, l)
	}
	files, _ = ReadFiles(f.dir)
	c, err = Verify(files, []ed25519.PublicKey{s.Public()}, nil)
	if err != nil || c.TornTail || len(c.Lines) != 2 {
		t.Fatalf("after the cut: %v", err)
	}
	// A torn line in a file that is not the newest is damage, not a killed write.
	f.now = f.now.AddDate(0, 1, 0)
	f.w.Append(ctx, walLine("000000010000000000000006"))
	old := filepath.Join(f.dir, FileName(f.now.AddDate(0, -1, 0)))
	b, _ := os.ReadFile(old)
	os.WriteFile(old, b[:len(b)-5], 0o640)
	files, _ = ReadFiles(f.dir)
	if _, err := Verify(files, []ed25519.PublicKey{s.Public()}, nil); !errors.Is(err, ErrTornMiddle) {
		t.Fatalf("torn middle: %v", err)
	}
}

// A repository of another PostgreSQL system takes no line (9.4): the empty database of a new server must not write beside the old
// objects.
func TestAnotherSystemWritesNothing(t *testing.T) {
	s := signer(t, 4)
	f := newFixture(t, s)
	if _, err := f.w.Append(context.Background(), baseLine(1)); err != nil {
		t.Fatal(err)
	}
	other := walLine("000000010000000000000007")
	other.SysID = "7599999999999999999"
	if _, err := f.w.Append(context.Background(), other); !errors.Is(err, ErrOtherSystem) {
		t.Fatalf("other system: %v", err)
	}
}

// chainOf writes n wal lines and returns the files and the keys.
func chainOf(t *testing.T, s *Signer, n int) ([][]byte, *fixture) {
	t.Helper()
	f := newFixture(t, s)
	for i := 0; i < n; i++ {
		seg := "0000000100000000000000" + strings.ToUpper(hex.EncodeToString([]byte{byte(i + 16)}))
		if _, err := f.w.Append(context.Background(), walLine(seg)); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := ReadFiles(f.dir)
	return files, f
}

// Every edit of the repository's catalog that the chain is there to catch: a changed field, a removed line, a swapped pair, a
// signature of another key, a non-canonical text, an unknown field, a forged line appended with a stolen link but no key.
func TestVerifyRefusesTampering(t *testing.T) {
	s := signer(t, 5)
	other := signer(t, 6)
	files, _ := chainOf(t, s, 5)
	pub := []ed25519.PublicKey{s.Public()}
	lines := bytes.Split(bytes.TrimSuffix(files[0], []byte("\n")), []byte("\n"))
	join := func(ls ...[]byte) [][]byte { return [][]byte{append(bytes.Join(ls, []byte("\n")), '\n')} }
	forged, _ := other.Sign(Line{N: 6, Prev: Hash(lines[4]), Kind: KindGap, Time: "2026-12-01T10:00:00Z", SysID: sysID, Reason: "forged"})
	forgedText, _ := forged.Marshal()
	cases := map[string][][]byte{
		"a changed size":        join(lines[0], bytes.Replace(lines[1], []byte(`"size":99`), []byte(`"size":98`), 1), lines[2], lines[3], lines[4]),
		"a removed line":        join(lines[0], lines[1], lines[3], lines[4]),
		"a swapped pair":        join(lines[0], lines[2], lines[1], lines[3], lines[4]),
		"a line of another key": join(lines[0], lines[1], lines[2], lines[3], lines[4], forgedText),
		"a space in a line":     join(lines[0], bytes.Replace(lines[1], []byte(`"n":2,`), []byte(`"n": 2,`), 1), lines[2], lines[3], lines[4]),
		"an unknown field":      join(lines[0], bytes.Replace(lines[1], []byte(`"sig":`), []byte(`"x":1,"sig":`), 1), lines[2], lines[3], lines[4]),
		"text after a line":     join(lines[0], append(append([]byte(nil), lines[1]...), []byte(` {}`)...), lines[2], lines[3], lines[4]),
		"a name with a path":    join(lines[0], bytes.Replace(lines[1], []byte(`"name":"0000`), []byte(`"name":"../0000`), 1), lines[2], lines[3], lines[4]),
	}
	for name, in := range cases {
		if _, err := Verify(in, pub, nil); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if _, err := Verify(files, []ed25519.PublicKey{other.Public()}, nil); !errors.Is(err, ErrSignature) {
		t.Errorf("the owner holds another key: %v", err)
	}
	if _, err := Verify(nil, pub, nil); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	// A line of the same system with the sysid changed is refused, even when it is signed.
	odd, _ := s.Sign(Line{N: 6, Prev: Hash(lines[4]), Kind: KindGap, Time: "2026-12-01T10:00:00Z", SysID: "7500000000000000000", Reason: "x"})
	oddText, _ := odd.Marshal()
	if _, err := Verify(join(lines[0], lines[1], lines[2], lines[3], lines[4], oddText), pub, nil); !errors.Is(err, ErrOtherSys) {
		t.Errorf("other system line: %v", err)
	}
}

// 9.4: a retired or stolen key signs no whole chain; a rotation leads on by a key line; the anchor takes a chain under an older
// half and ignores what follows it.
func TestVerifyKeysAndAnchor(t *testing.T) {
	k1, k2 := signer(t, 11), signer(t, 12)
	f := newFixture(t, k1)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		f.w.Append(ctx, walLine("0000000100000000000000"+strings.ToUpper(hex.EncodeToString([]byte{byte(i + 16)}))))
	}
	// A chain wholly under k1 is forged by a thief who holds k1; the owner has since been given k2.
	files, _ := ReadFiles(f.dir)
	both := []ed25519.PublicKey{k1.Public(), k2.Public()}
	if _, err := Verify(files, both, nil); !errors.Is(err, ErrKeyEnd) {
		t.Fatalf("a chain under the retired half: %v", err)
	}
	anchor := &Anchor{N: 3, Hash: lastHash(t, files)}
	if c, err := Verify(files, both, anchor); err != nil || len(c.Lines) != 3 {
		t.Fatalf("the anchor takes it: %v", err)
	}
	if _, err := Verify(files, both, &Anchor{N: 3, Hash: sum("x")}); !errors.Is(err, ErrAnchor) {
		t.Fatalf("wrong anchor hash: %v", err)
	}
	if _, err := Verify(files, both, &Anchor{N: 9, Hash: sum("x")}); !errors.Is(err, ErrAnchor) {
		t.Fatalf("a cut chain that lacks the anchor: %v", err)
	}
	// The rotation: k1 writes a key line naming k2, k2 signs on. verify.pub holds k1 only, or both: the chain ends under k2 either way.
	if _, err := f.w.Append(ctx, Line{Kind: KindKey, SysID: sysID, Rcpt: sum("recipients"), NewKey: k2.PublicBase64()}); err != nil {
		t.Fatal(err)
	}
	// A chain whose last line is a key line that names k2 was signed by k1 alone, and k2 is public: it ends under the older half. A thief
	// who holds k1 can write exactly this (round 1, P7A5-r1-1).
	files, _ = ReadFiles(f.dir)
	if _, err := Verify(files, both, nil); !errors.Is(err, ErrKeyEnd) {
		t.Fatalf("a chain that ends in a key line naming the newest half: %v", err)
	}
	if c, err := Verify(files, both, &Anchor{N: 4, Hash: lastHash(t, files)}); err != nil || !c.Key.Equal(k2.Public()) {
		t.Fatalf("the anchor takes a chain that ends in the key line: %v", err)
	}
	f.w.Signer = k2
	if _, err := f.w.Append(ctx, walLine("000000010000000000000030")); err != nil {
		t.Fatal(err)
	}
	files, _ = ReadFiles(f.dir)
	for name, keys := range map[string][]ed25519.PublicKey{"old half only": {k1.Public()}, "both halves": both} {
		c, err := Verify(files, keys, nil)
		if err != nil || !c.Key.Equal(k2.Public()) || len(c.Lines) != 5 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key line signed by anyone but the key in force changes nothing: k2 may not name a key before it holds the chain.
	thief := signer(t, 13)
	kl, _ := thief.Sign(Line{N: 6, Prev: lastHash(t, files), Kind: KindKey, Time: "2026-12-01T10:00:00Z", SysID: sysID, NewKey: thief.PublicBase64()})
	kt, _ := kl.Marshal()
	forged := [][]byte{append(append([]byte(nil), files[0]...), append(kt, '\n')...)}
	if _, err := Verify(forged, both, nil); !errors.Is(err, ErrSignature) {
		t.Errorf("a key line of a thief: %v", err)
	}
	// Lines after the anchor are not trusted: a closed chain with a forged line after --last.
	c, err := Verify(forged, both, &Anchor{N: 5, Hash: lastHash(t, files)})
	if err != nil || len(c.Lines) != 5 || c.Ignored != 1 {
		t.Fatalf("after the anchor: %v %+v", err, c)
	}
}

func lastHash(t *testing.T, files [][]byte) string {
	t.Helper()
	body := bytes.TrimSuffix(files[len(files)-1], []byte("\n"))
	return Hash(body[bytes.LastIndexByte(body, '\n')+1:])
}

// verify.pub and sign.key round trip and refuse each other.
func TestKeyFiles(t *testing.T) {
	s := signer(t, 21)
	s2, err := ParseSigner(s.Text())
	if err != nil || !s2.Public().Equal(s.Public()) {
		t.Fatalf("round trip: %v", err)
	}
	keys, err := ParseVerifyKeys([]byte("# first\n" + s.PublicText() + "\n\n" + signer(t, 22).PublicText() + "\n"))
	if err != nil || len(keys) != 2 || !keys[0].Equal(s.Public()) {
		t.Fatalf("verify.pub: %v", err)
	}
	if _, err := ParseVerifyKeys(s.Text()); err == nil {
		t.Fatal("a private key in verify.pub")
	}
	if _, err := ParseSigner([]byte(s.PublicText())); err == nil {
		t.Fatal("a public key as sign.key")
	}
	if _, err := ParseVerifyKeys([]byte("# nothing\n")); err == nil {
		t.Fatal("empty verify.pub")
	}
}

func TestObjectNames(t *testing.T) {
	ok := map[Kind][]string{
		KindBase:       {"base-20261201T100000Z-1.zst.age"},
		KindClickHouse: {"clickhouse-20261201T043000Z-12.zst.age"},
		KindSecrets:    {"secrets-20261201T100000Z-3.zst.age"},
		KindWAL: {"000000010000000000000003.zst.age", "000000010000000000000003.partial.zst.age",
			"000000010000000000000003.00000028.backup.zst.age", "00000002.history.zst.age"},
	}
	for k, names := range ok {
		for _, n := range names {
			if !ObjectNameOK(k, n) {
				t.Errorf("%s %s refused", k, n)
			}
		}
	}
	bad := map[Kind][]string{
		KindBase:    {"base-20261201T100000Z-1.zst", "../base-20261201T100000Z-1.zst.age", "clickhouse-20261201T043000Z-1.zst.age", "base-20261201T100000Z-1.zst.age/x"},
		KindSecrets: {"secrets.zst.age", "secrets-x.zst.age"},
		KindWAL:     {"0000000100000000000000.zst.age", "000000010000000000000003.zst", "000000010000000000000003.sh.zst.age", "00000000.history.zst.age.age"},
	}
	for k, names := range bad {
		for _, n := range names {
			if ObjectNameOK(k, n) {
				t.Errorf("%s %s accepted", k, n)
			}
		}
	}
	if tl, ok := WALTimeline("0000000A0000000000000003.zst.age"); !ok || tl != 10 {
		t.Fatalf("timeline: %d %v", tl, ok)
	}
	if tl, ok := WALTimeline("00000003.history.zst.age"); !ok || tl != 3 {
		t.Fatalf("history timeline: %d %v", tl, ok)
	}
	if ObjectPath(Line{Kind: KindWAL, Timeline: 2, Name: "000000020000000000000001.zst.age"}) != "wal/00000002/000000020000000000000001.zst.age" {
		t.Fatal("wal path")
	}
}

// Remove refuses anything but an older monthly file.
func TestRemoveOnlyOlderMonthlyFiles(t *testing.T) {
	s := signer(t, 31)
	f := newFixture(t, s)
	ctx := context.Background()
	f.w.Append(ctx, walLine("000000010000000000000003"))
	f.now = f.now.AddDate(0, 1, 0)
	f.w.Append(ctx, walLine("000000010000000000000004"))
	err := f.w.Update(ctx, func(tx *Tx) error {
		if tx.Remove(FileName(f.now)) == nil {
			t.Error("the newest file was removed")
		}
		if tx.Remove("../x.jsonl") == nil {
			t.Error("a path was removed")
		}
		return tx.Remove(FileName(f.now.AddDate(0, -1, 0)))
	})
	if err != nil {
		t.Fatal(err)
	}
	names, _ := ListFiles(f.dir)
	if len(names) != 1 {
		t.Fatalf("files: %v", names)
	}
}

const (
	goldSig  = "c8NTzkZb+H6ycHPZ4LGPX9iTkNIKgmfx42ICrC0cQecrAho2S3DiPCcY9jSVpt8NFKzud8oYvmajzydV8jX4Dg=="
	goldHash = "1b8c8753eb62ad272705ce68f28997bb2f04679417a3e3659cb4c653d17e4e1b"
)

// A writer killed between two of the copies a new month carries (P7A5-r1-14) leaves a file that names the new month already. The next
// line finishes the carry from what the file holds, and a file that has all of them gets no second set.
func TestCarryIsFinishedAfterAKilledWriter(t *testing.T) {
	s := signer(t, 3)
	f := newFixture(t, s)
	ctx := context.Background()
	restore := func(stopped string) Line {
		return Line{Kind: KindRestore, SysID: sysID, Rcpt: sum("recipients"), Restore: &RestoreInfo{
			To: "2026-12-01T09:00:00Z", Timeline: 2, Parent: 1, ForkLSN: "0/5000000",
			StoppedAt: stopped, PromotedAt: stopped, HeadID: 70, CutHeadID: 90, CutHeadHash: sum("cut"),
		}}
	}
	if _, err := f.w.Append(ctx, baseLine(1)); err != nil {
		t.Fatal(err)
	}
	r1, _ := f.w.Append(ctx, restore("2026-12-01T10:05:00Z"))
	r2, _ := f.w.Append(ctx, restore("2026-12-02T10:05:00Z"))
	f.now = time.Date(2027, 1, 2, 0, 0, 5, 0, time.UTC)
	// The writer wrote the first copy and was killed.
	err := f.w.Update(ctx, func(tx *Tx) error {
		c := *r1.Restore
		c.Of = r1.N
		_, err := tx.write("catalog-202701.jsonl", Line{Kind: KindRestore, SysID: sysID, Rcpt: sum("recipients"), Time: "2027-01-02T00:00:05Z", Restore: &c})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second append must not carry again
		if _, err := f.w.Append(ctx, walLine("00000002000000000000000"+itoa(i+1))); err != nil {
			t.Fatal(err)
		}
	}
	files, err := ReadFiles(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(files, []ed25519.PublicKey{s.Public()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	origins := map[int64]int{}
	for _, l := range c.Lines {
		if l.Kind == KindRestore && l.Restore.Of != 0 {
			origins[l.Restore.Of]++
		}
	}
	if len(origins) != 2 || origins[r1.N] != 1 || origins[r2.N] != 1 {
		t.Fatalf("the carried copies by origin: %v", origins)
	}
	// A new file that a torn first line left empty is begun again, not skipped.
	f.now = time.Date(2027, 2, 1, 0, 0, 5, 0, time.UTC)
	if err := os.WriteFile(filepath.Join(f.dir, "catalog-202702.jsonl"), []byte(`{"n":9,"pr`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := f.w.Append(ctx, walLine("000000020000000000000003")); err != nil {
		t.Fatal(err)
	}
	files, _ = ReadFiles(f.dir)
	c, err = Verify(files, []ed25519.PublicKey{s.Public()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	feb := bytes.Count(files[len(files)-1], []byte(`"kind":"restore"`))
	if feb != 2 {
		t.Fatalf("restore copies in the file that began with a torn line: %d", feb)
	}
}
