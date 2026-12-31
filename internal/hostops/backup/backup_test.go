package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

const (
	seg3 = "000000010000000000000003"
	seg4 = "000000010000000000000004"
)

func kinds(ls []catalog.Line) string {
	var s []string
	for _, l := range ls {
		s = append(s, string(l.Kind))
	}
	return strings.Join(s, ",")
}

// The first wal run with recipients makes `.on`, writes a gap line (the recovery window starts at the first base) and asks for a
// base; the queue is then encrypted, catalogued and emptied in that order, and every object opens to its plain content and verifies.
func TestWALRunArchivesAndChains(t *testing.T) {
	r := newRig(t)
	r.queue(seg3, "segment three")
	r.queue(seg4, "segment four")
	r.queue("00000002.history", "1\t0/5000000\tno recovery target specified\n")
	rep, err := r.env.WALRun(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OnCreated || !rep.GapWritten || !rep.NeedBase || rep.Archived != 3 || rep.Waiting != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if got := kinds(r.lines()); got != "gap,wal,wal,wal" {
		t.Fatalf("lines: %s", got)
	}
	if _, err := os.Stat(filepath.Join(r.env.Paths.WALArchive, seg3)); !os.IsNotExist(err) {
		t.Fatal("the plain copy is still in the queue")
	}
	if got := string(r.open("wal/00000001/" + seg4 + ".zst.age")); got != "segment four" {
		t.Fatalf("plain content: %q", got)
	}
	if got := string(r.open("wal/00000002/00000002.history.zst.age")); !strings.Contains(got, "0/5000000") {
		t.Fatalf("history: %q", got)
	}
	if v := r.verify(); !v.OK() || v.Objects != 3 {
		t.Fatalf("verify: %+v", v)
	}
	// A second run finds nothing to do, and writes no line.
	rep, err = r.env.WALRun(context.Background())
	if err != nil || rep.Archived != 0 || rep.OnCreated || len(r.lines()) != 4 {
		t.Fatalf("second run: %+v %v", rep, err)
	}
}

// 9.4 and 13.4: a run killed between object and line left an object nobody catalogued (replaced, never adopted), and a run killed
// between line and delete left a plain copy whose line exists (deleted, no second line). The same name with other content stays
// queued and is reported, never overwritten.
func TestWALRunAfterAKill(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.queue(seg3, "first")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	before := len(r.lines())
	// Killed between the line and the delete: the plain copy is back, with the same content.
	r.queue(seg3, "first")
	rep, err := r.env.WALRun(ctx)
	if err != nil || rep.Duplicates != 1 || rep.Archived != 0 || len(r.lines()) != before {
		t.Fatalf("again, same content: %+v %v", rep, err)
	}
	// Another content under that name: it stays, the conflict is named.
	r.queue(seg3, "other")
	rep, err = r.env.WALRun(ctx)
	if err != nil || len(rep.Conflicts) != 1 || rep.Waiting != 1 || len(r.lines()) != before {
		t.Fatalf("again, other content: %+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(r.env.Paths.WALArchive, seg3)); string(b) != "other" {
		t.Fatal("the queued file was changed")
	}
	if got := string(r.open("wal/00000001/" + seg3 + ".zst.age")); got != "first" {
		t.Fatalf("the object was overwritten: %q", got)
	}
	os.Remove(filepath.Join(r.env.Paths.WALArchive, seg3))
	// Killed between the object and its line: an object with no line, and the segment in the queue.
	obj := filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg4+".zst.age")
	os.WriteFile(obj, []byte("a half object from a killed run"), 0o640)
	os.WriteFile(filepath.Join(r.env.Paths.Repo, "wal", "00000001", "."+seg4+".zst.age.deadbeef.tmp"), []byte("tmp"), 0o640)
	// A temporary file of a killed run is hours old; a fresh one belongs to a run that is writing it (P7A5-r2-1).
	killed := filepath.Join(r.env.Paths.Repo, "wal", "00000001", "."+seg4+".zst.age.deadbeef.tmp")
	hours := r.now.Add(-3 * time.Hour)
	if err := os.Chtimes(killed, hours, hours); err != nil {
		t.Fatal(err)
	}
	r.queue(seg4, "second")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if got := string(r.open("wal/00000001/" + seg4 + ".zst.age")); got != "second" {
		t.Fatalf("the unlined object was adopted: %q", got)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify: %+v", v)
	}
	ents, _ := os.ReadDir(filepath.Join(r.env.Paths.Repo, "wal", "00000001"))
	for _, e := range ents {
		if isTemp(e.Name()) {
			t.Fatalf("a temporary file stayed: %s", e.Name())
		}
	}
}

// 9.3: with no valid recipient nothing is written, and `.on` goes so archive.sh drops segments instead of filling the volume.
func TestWALRunWithoutRecipients(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.queue(seg3, "x")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	n := len(r.lines())
	for name, content := range map[string]string{"empty": "# none\n", "secret key": "AGE-SECRET-KEY-PQ-1QQQQ\n"} {
		if err := os.WriteFile(r.env.Paths.recipients(), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		r.queue(seg4, "y")
		rep, err := r.env.WALRun(ctx)
		if err != nil || !rep.NoRecipient || len(r.lines()) != n {
			t.Fatalf("%s: %+v %v", name, rep, err)
		}
		if _, err := os.Stat(filepath.Join(r.env.Paths.WALArchive, ".on")); !os.IsNotExist(err) {
			t.Fatalf("%s: .on stayed", name)
		}
		os.Remove(filepath.Join(r.env.Paths.WALArchive, seg4))
	}
}

// Another recipients.txt than the last run saw raises a note with both fingerprints, once; the next run says nothing.
func TestWALRunNotesNewRecipients(t *testing.T) {
	r := newRig(t)
	var notes []map[string]string
	r.env.Note = func(_ context.Context, ev string, f map[string]string) error {
		if ev == "backup.recipients" {
			notes = append(notes, f)
		}
		return nil
	}
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil || len(notes) != 0 {
		t.Fatalf("first run: %v %v", err, notes)
	}
	if err := r.env.SetRecipients(append([]byte("# a new file\n"), r.recips...)); err != nil {
		t.Fatal(err)
	}
	rep, err := r.env.WALRun(ctx)
	if err != nil || !rep.RecipientsChanged || len(notes) != 1 || len(notes[0]["old"]) != 16 || notes[0]["old"] == notes[0]["new"] {
		t.Fatalf("changed run: %+v %v %v", rep, err, notes)
	}
	if rep, _ = r.env.WALRun(ctx); rep.RecipientsChanged || len(notes) != 1 {
		t.Fatalf("a note twice: %+v", rep)
	}
	if err := r.env.SetRecipients([]byte("not a recipient\n")); err == nil {
		t.Fatal("a bad recipients file replaced the good one")
	}
}

// A queue that passed its limit leaves `.gap`: the window is closed once (not each minute), the queue is emptied, `.gap` goes and a
// base is asked for.
func TestWALRunClosesTheWindowAfterAnOverflow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.queue(seg3, "x")
	os.WriteFile(filepath.Join(r.env.Paths.WALArchive, ".gap"), nil, 0o640)
	rep, err := r.env.WALRun(ctx)
	if err != nil || !rep.GapWritten || !rep.NeedBase || rep.Archived != 1 {
		t.Fatalf("overflow run: %+v %v", rep, err)
	}
	if _, err := os.Stat(filepath.Join(r.env.Paths.WALArchive, ".gap")); !os.IsNotExist(err) {
		t.Fatal(".gap stayed with an empty queue")
	}
	// `.gap` is there while a conflict keeps the queue from emptying: the line is written once.
	os.WriteFile(filepath.Join(r.env.Paths.WALArchive, ".gap"), nil, 0o640)
	r.queue(seg3, "other")
	gaps := func() int {
		n := 0
		for _, l := range r.lines() {
			if l.Kind == catalog.KindGap && l.Reason == "queue" {
				n++
			}
		}
		return n
	}
	before := gaps()
	for i := 0; i < 3; i++ {
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if gaps() != before {
		t.Fatalf("gap lines: %d then %d", before, gaps())
	}
	if _, err := os.Stat(filepath.Join(r.env.Paths.WALArchive, ".gap")); err != nil {
		t.Fatal(".gap was removed with a segment still queued")
	}
}

// A database that is down does not stop the queue from draining: the system id of the repository's last line is used; and a
// database of another system writes nothing.
func TestWALRunSystemId(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.queue(seg3, "x")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.pg.down = true
	r.queue(seg4, "y")
	if rep, err := r.env.WALRun(ctx); err != nil || rep.Archived != 1 {
		t.Fatalf("down: %+v %v", rep, err)
	}
	r.pg.down = false
	r.pg.sys = "7599999999999999999"
	r.queue("000000010000000000000005", "z")
	if _, err := r.env.WALRun(ctx); err == nil {
		t.Fatal("a database of another system wrote beside the old objects")
	}
}

// The base run: the three files of the staging directory become one object that opens, the line carries the facts of 9.4, and the
// staging copy is gone whatever happened.
func TestBaseRun(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	rep, err := r.env.BaseRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Timeline != 1 || rep.StartLSN != "0/3000028" || rep.EndLSN != "0/3000100" {
		t.Fatalf("report: %+v", rep)
	}
	ls := r.lines()
	if len(ls) != 1 || ls[0].Kind != catalog.KindBase || ls[0].Migration != 138 || ls[0].PGVersion != "18.7" || ls[0].Counts.Tenants != 5 || ls[0].Release != "1.0.0" {
		t.Fatalf("lines: %+v", ls)
	}
	files := untar(t, r.open("base/"+ls[0].Name))
	if len(files) != 3 || len(files["base.tar"]) != 20000 || string(files["pg_wal.tar"]) != "wal" {
		t.Fatalf("object holds %d files", len(files))
	}
	if ents, _ := os.ReadDir(r.env.Paths.Staging); len(ents) != 0 {
		t.Fatalf("staging holds %d entries", len(ents))
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify: %+v", v)
	}
	// A second base in the same second gets its own name.
	if rep2, err := r.env.BaseRun(ctx); err != nil || rep2.Object == rep.Object {
		t.Fatalf("second base: %+v %v", rep2, err)
	}
	// An extra file in the staging directory, a manifest of another system and a repository of another system each end the run with
	// no object, no line and no staging copy.
	n := len(r.lines())
	r.pg.extra = "stranger.sh"
	if _, err := r.env.BaseRun(ctx); err == nil {
		t.Fatal("a base with a stranger's file")
	}
	r.pg.extra, r.pg.manSys = "", "7500000000000000001"
	if _, err := r.env.BaseRun(ctx); err == nil {
		t.Fatal("a base whose manifest names another system")
	}
	r.pg.manSys, r.pg.sys = "", "7500000000000000002"
	if _, err := r.env.BaseRun(ctx); err == nil {
		t.Fatal("a base of another system")
	}
	if len(r.lines()) != n {
		t.Fatal("a failed base wrote a line")
	}
	if ents, _ := os.ReadDir(r.env.Paths.Staging); len(ents) != 0 {
		t.Fatalf("staging holds %d entries after the failures", len(ents))
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify after the failures: %+v", v)
	}
}

// verify names what the chain alone does not: an object whose bytes changed, one that is cut, one with no line, and passes a line
// whose object has aged.
func TestVerifyFindsAChangedObject(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.queue(seg3, "x")
	r.queue(seg4, "y")
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("clean: %+v", v)
	}
	p3 := filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg3+".zst.age")
	b, _ := os.ReadFile(p3)
	b[len(b)-3] ^= 1
	os.WriteFile(p3, b, 0o640)
	p4 := filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg4+".zst.age")
	b4, _ := os.ReadFile(p4)
	os.WriteFile(p4, b4[:len(b4)-1], 0o640)
	os.WriteFile(filepath.Join(r.env.Paths.Repo, "wal", "00000001", "000000010000000000000009.zst.age"), []byte("made by a stranger"), 0o640)
	v := r.verify()
	if len(v.Problems) != 3 {
		t.Fatalf("problems: %v", v.Problems)
	}
	os.Remove(p3)
	os.Remove(p4)
	os.Remove(filepath.Join(r.env.Paths.Repo, "wal", "00000001", "000000010000000000000009.zst.age"))
	if v := r.verify(); !v.OK() || v.Aged != 2 {
		t.Fatalf("aged: %+v", v)
	}
}

func TestKeygenAndInit(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "compose.env")
	os.WriteFile(marker, nil, 0o600)
	if _, err := Keygen(filepath.Join(dir, "k"), []string{marker}); err == nil {
		t.Fatal("keys were made on a server")
	}
	if _, err := os.Stat(filepath.Join(dir, "k")); err == nil {
		t.Fatal("a directory was made on a server")
	}
	files, err := Keygen(filepath.Join(dir, "k"), nil)
	if err != nil || len(files) != 3 {
		t.Fatalf("keygen: %v %v", files, err)
	}
	if _, err := Keygen(filepath.Join(dir, "k"), nil); err == nil {
		t.Fatal("a second keygen replaced the identities")
	}
	// init never replaces the key. While the repository has no line the key has signed nothing, so a second init prints its public half
	// again (the first run may have been cut before it printed, P7A5-r1-19); once a line exists it refuses.
	r := newRig(t)
	first, _ := os.ReadFile(r.env.Paths.signKey())
	again, err := r.env.Init(context.Background(), r.recips, -1)
	if err != nil || again.VerifyPub != catalogPubOf(t, first) {
		t.Fatalf("init on a key that signed nothing: %+v %v", again, err)
	}
	if now, _ := os.ReadFile(r.env.Paths.signKey()); string(now) != string(first) {
		t.Fatal("the catalog key changed")
	}
	if _, err := r.env.BaseRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.Init(context.Background(), r.recips, -1); err == nil {
		t.Fatal("init ran on a repository that has a chain")
	}
	if now, _ := os.ReadFile(r.env.Paths.signKey()); string(now) != string(first) {
		t.Fatal("the catalog key changed")
	}
	// The recipients file placed at its path by the owner is the file init was pointed at; a different one is refused before any key.
	r2 := newRig2(t, false)
	os.MkdirAll(r2.env.Paths.Conf, 0o700)
	if err := os.WriteFile(r2.env.Paths.recipients(), r2.recips, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := r2.env.Init(context.Background(), r2.recips, -1)
	if err != nil || res.VerifyPub == "" {
		t.Fatalf("init with recipients.txt in place: %+v %v", res, err)
	}
	r3 := newRig2(t, false)
	os.MkdirAll(r3.env.Paths.Conf, 0o700)
	if err := os.WriteFile(r3.env.Paths.recipients(), []byte("# other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r3.env.Init(context.Background(), r3.recips, -1); err == nil {
		t.Fatal("init over a different recipients.txt")
	}
	if _, err := os.Stat(r3.env.Paths.signKey()); err == nil {
		t.Fatal("a key was made although init stopped on recipients.txt")
	}
	if _, err := r.env.Init(context.Background(), []byte("junk"), -1); err == nil {
		t.Fatal("init with junk recipients")
	}
}

func TestAuthorizedKeyLine(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder0000000 pull@offsite"
	got, err := AuthorizedKeyLine("203.0.113.7", key, "/usr/local/lib/ctrlz/pull-gate.sh")
	want := `restrict,from="203.0.113.7",command="/usr/local/lib/ctrlz/pull-gate.sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder0000000`
	if err != nil || got != want {
		t.Fatalf("line: %q %v", got, err)
	}
	for name, c := range map[string][3]string{
		"an option in the key": {"203.0.113.7", `command="x" ` + key, "g"},
		"two keys":             {"203.0.113.7", key + "\n" + key, "g"},
		"a quote in from":      {`1.2.3.4",command="evil`, key, "g"},
		"a quote in the gate":  {"1.2.3.4", key, `g" ssh-rsa`},
		"no from":              {"", key, "g"},
	} {
		if _, err := AuthorizedKeyLine(c[0], c[1], c[2]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A base run killed after the object was renamed into place and before its line was written leaves an object nobody names. The next
// base run removes it, so verify does not report it every night and retention is not stopped for good (P7A5-r1-9).
func TestBaseRunRemovesAnObjectThatHasNoLine(t *testing.T) {
	r := newRig(t)
	ctx := testCtx()
	rep, err := r.env.BaseRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(r.env.Paths.Repo, "base", setName(catalog.KindBase, r.now.Add(-time.Hour), 1))
	if err := os.WriteFile(orphan, []byte("a base that was cut before its line"), 0o640); err != nil {
		t.Fatal(err)
	}
	if v := r.verify(); v.OK() {
		t.Fatal("the orphan was not seen by verify")
	}
	r.now = r.now.Add(24 * time.Hour)
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(orphan); !os.IsNotExist(err) {
		t.Fatalf("the orphan stayed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.env.Paths.Repo, "base", rep.Object)); err != nil {
		t.Fatalf("the base that has a line was removed: %v", err)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify after the clean-up: %+v", v)
	}
}

// `backup allow-pull` installs the gate and the account's one line (P7A5-r1-8); a key or an address that is refused writes nothing.
func TestAllowPull(t *testing.T) {
	dir := t.TempDir()
	o := AllowPullOptions{Home: filepath.Join(dir, "home"), Gate: filepath.ToSlash(filepath.Join(dir, "lib", "pull-gate.sh")), From: "203.0.113.7",
		Key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder0000000 pull@offsite"}
	if err := AllowPull(o); err == nil {
		t.Fatal("an account without a home")
	}
	if err := os.MkdirAll(o.Home, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := o
	bad.Key = "ssh-ed25519 AAAA\ncommand=\"evil\" ssh-ed25519 BBBB"
	if err := AllowPull(bad); err == nil {
		t.Fatal("two keys were accepted")
	}
	if _, err := os.Lstat(o.Gate); err == nil {
		t.Fatal("a refused key left a gate behind")
	}
	if err := AllowPull(o); err != nil {
		t.Fatal(err)
	}
	gate, _ := os.ReadFile(o.Gate)
	if string(gate) != string(PullGateScript()) {
		t.Fatal("the gate is not the embedded script")
	}
	line, _ := os.ReadFile(filepath.Join(o.Home, ".ssh", "authorized_keys"))
	want := `restrict,from="203.0.113.7",command="` + o.Gate + `" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderPlaceholderPlaceholder0000000` + "\n"
	if string(line) != want {
		t.Fatalf("authorized_keys: %q", line)
	}
	if err := AllowPull(o); err != nil {
		t.Fatalf("a second run: %v", err)
	}
}

// The `wal` run holds no host lock, so a base run may be writing its temporary object while the timer starts it. Its clean-up must
// leave a fresh temporary file in base/, clickhouse/ and secrets/ alone, and remove only an old one in the directories it may write
// itself (P7A5-r2-1).
func TestWALRunLeavesTheTemporaryObjectOfAnotherRun(t *testing.T) {
	r := newRig(t)
	ctx := testCtx()
	repo := r.env.Paths.Repo
	mk := func(rel string, age time.Duration) string {
		p := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("in flight"), 0o640); err != nil {
			t.Fatal(err)
		}
		at := r.now.Add(-age)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		return p
	}
	liveBase := mk("base/.base-x-1.zst.age.aabbcc.tmp", time.Second)
	killedBase := mk("base/.base-y-1.zst.age.aabbcc.tmp", 3*time.Hour)
	liveSecrets := mk("secrets/.secrets-x-1.zst.age.aabbcc.tmp", time.Second)
	killedSecrets := mk("secrets/.secrets-y-1.zst.age.aabbcc.tmp", 3*time.Hour)
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{liveBase, killedBase, liveSecrets} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("a `wal` run removed %s: %v", filepath.Base(p), err)
		}
	}
	if _, err := os.Lstat(killedSecrets); !os.IsNotExist(err) {
		t.Errorf("a killed run's temporary file in secrets/ stayed: %v", err)
	}
	// The base run holds the host lock, so base/ is its own: every temporary file there is a killed run's. A secrets file is not.
	liveSecrets2 := mk("secrets/.secrets-z-1.zst.age.aabbcc.tmp", time.Second)
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{liveBase, killedBase} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("a base run left %s: %v", filepath.Base(p), err)
		}
	}
	for _, p := range []string{liveSecrets, liveSecrets2} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("a base run removed %s: %v", filepath.Base(p), err)
		}
	}
}

// A secrets object has no line for a moment after the `wal` run renamed it into place, with no host lock; a base run's orphan sweep
// must not take it, and must take one that is old (P7A5-r2-2).
func TestBaseRunKeepsAFreshSecretsObjectWithoutALine(t *testing.T) {
	r := newRig(t)
	ctx := testCtx()
	dir := filepath.Join(r.env.Paths.Repo, "secrets")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, setName(catalog.KindSecrets, r.now.Add(-time.Minute), 1))
	stale := filepath.Join(dir, setName(catalog.KindSecrets, r.now.Add(-48*time.Hour), 1))
	for _, p := range []string{fresh, stale} {
		if err := os.WriteFile(p, []byte("a secrets set"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	at := r.now.Add(-3 * time.Hour)
	if err := os.Chtimes(stale, at, at); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Errorf("the object a `wal` run is naming was removed: %v", err)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("an old unnamed secrets object stayed: %v", err)
	}
}
