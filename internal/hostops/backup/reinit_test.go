package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// restored is a restore value of the chain: a new timeline out of the one before it.
func restored(timeline int, head int64) catalog.RestoreInfo {
	return catalog.RestoreInfo{
		Timeline: timeline, Parent: timeline - 1, ForkLSN: "0/5000000", Flags: []string{"clickhouse"},
		StoppedAt: "2026-12-01T08:00:00Z", PromotedAt: "2026-12-01T08:30:00Z", HeadID: head,
	}
}

func (r *rig) appendLines(lines ...catalog.Line) {
	r.t.Helper()
	w, err := r.env.writer()
	if err != nil {
		r.t.Fatal(err)
	}
	rc, err := r.env.loadRecipients()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, l := range lines {
		l.SysID, l.Rcpt = testSys, rc.Hash
		if _, err := w.Append(testCtx(), l); err != nil {
			r.t.Fatal(err)
		}
	}
}

// reinitRig is a repository with two restores in it, the older one also as the copy a new month would carry, and a database on the timeline of
// the newer one.
func reinitRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	first, second := restored(2, 7), restored(3, 9)
	r.appendLines(catalog.Line{Kind: catalog.KindRestore, Restore: &first})
	carried := first
	carried.Of = r.lines()[0].N
	r.appendLines(
		catalog.Line{Kind: catalog.KindRestore, Restore: &carried},
		catalog.Line{Kind: catalog.KindRestore, Restore: &second},
	)
	r.pg.timeline = "3"
	r.env.Audit = &fakeAudit{ok: true}
	return r
}

func (r *rig) request() ReinitRequest { return ReinitRequest{VerifyKeys: r.keys} }

func catalogBytes(t *testing.T, dir string) []byte {
	t.Helper()
	files, err := catalog.ReadFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Join(files, nil)
}

// newKeys are the keys the command's answer tells the owner to keep.
func newKeys(t *testing.T, res ReinitResult) []ed25519.PublicKey {
	t.Helper()
	keys, err := catalog.ParseVerifyKeys([]byte(res.VerifyPub))
	if err != nil || len(keys) != 1 {
		t.Fatalf("verify key %q: %v", res.VerifyPub, err)
	}
	return keys
}

// checkNewRepository judges what every finished run must leave, whatever stopped it on the way.
func checkNewRepository(t *testing.T, r *rig, res ReinitResult, old []byte, oldKeys []ed25519.PublicKey) {
	t.Helper()
	if res.Retired != r.env.Paths.retiredName(1) {
		t.Fatalf("retired %q", res.Retired)
	}
	// Mutation: the old repository is deleted, or a line is written into it after the move.
	if got := catalogBytes(t, res.Retired); !bytes.Equal(got, old) {
		t.Fatal("the retired catalog is not the old one, byte for byte")
	}
	keys := newKeys(t, res)
	chain, err := catalog.Verify([][]byte{catalogBytes(t, r.env.Paths.Repo)}, keys, nil)
	if err != nil {
		t.Fatalf("the new chain under the new key: %v", err)
	}
	// Mutation: the new chain is signed by the old key, so the thief still signs it.
	if _, err := catalog.Verify([][]byte{catalogBytes(t, r.env.Paths.Repo)}, oldKeys, nil); !errors.Is(err, catalog.ErrSignature) {
		t.Fatalf("the old keys opened the new chain: %v", err)
	}
	var got []catalog.RestoreInfo
	gap, base := -1, -1
	for i, l := range chain.Lines {
		switch l.Kind {
		case catalog.KindRestore:
			got = append(got, *l.Restore)
		case catalog.KindGap:
			if l.Reason == reinitGap {
				gap = i
			}
		case catalog.KindBase:
			base = i
		}
	}
	// Mutation: the carried copy is written as a third restore, the order is lost, or a value keeps the number of a line of the old chain.
	if want := []catalog.RestoreInfo{restored(2, 7), restored(3, 9)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("restore values %+v", got)
	}
	if gap < 0 || base < gap {
		t.Fatalf("gap at %d, base at %d: a base must follow the gap line", gap, base)
	}
	local, err := r.env.LocalKeys()
	if err != nil || len(local) != 1 || !local[0].Equal(keys[0]) {
		t.Fatalf("the host still trusts another key than the new one: %d %v", len(local), err)
	}
	for _, p := range []string{r.env.Paths.reinitPath(), r.env.Paths.reinitStaging(), r.env.Paths.signKeyNew()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left: %v", filepath.Base(p), err)
		}
	}
	// Mutation: the marker is left to the first wal run, and archive.sh drops the segments of the base's window.
	if _, err := os.Lstat(r.env.Paths.walOnMarker()); err != nil {
		t.Fatalf("archiving is not on: %v", err)
	}
	// The new repository goes on: the minute run archives into it.
	r.queue("000000030000000000000009", "segment")
	// Whatever waited while the writers were shut goes in as well.
	if rep, err := r.env.WALRun(testCtx()); err != nil || rep.Archived < 1 || rep.Waiting != 0 || rep.GapWritten {
		t.Fatalf("wal after the new chain: %+v %v", rep, err)
	}
	if got := r.lines(); got[len(got)-1].Name != "000000030000000000000009.zst.age" {
		t.Fatalf("the newest line is %q", got[len(got)-1].Name)
	}
}

func TestReinitMovesTheRepositoryAsideAndStartsOneUnderANewKey(t *testing.T) {
	r := reinitRig(t)
	var noted []string
	r.env.Note = func(_ context.Context, action string, _ map[string]string) error {
		noted = append(noted, action)
		return nil
	}
	old := catalogBytes(t, r.env.Paths.Repo)
	oldSigner, err := r.env.loadSigner()
	if err != nil {
		t.Fatal(err)
	}
	// A rotation the old key had begun ends with the old chain.
	if err := os.WriteFile(r.env.Paths.signKeyNext(), []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := r.env.Reinit(testCtx(), r.request())
	if err != nil || res.BaseErr != nil || res.Resumed || res.Restores != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	checkNewRepository(t, r, res, old, r.keys)
	// Mutation: the swap records no time, and only the old server's line times say when the copy was set aside.
	if at, ok, err := SetAsideAt(res.Retired); err != nil || !ok || at.Sub(r.env.Now()).Abs() > time.Hour {
		t.Fatalf("set aside at %v %v %v", at, ok, err)
	}
	signer, err := r.env.loadSigner()
	if err != nil || signer.PublicBase64() == oldSigner.PublicBase64() {
		t.Fatalf("sign.key was not replaced: %v", err)
	}
	if _, err := os.Lstat(r.env.Paths.signKeyNext()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sign.key.next stays: %v", err)
	}
	if len(noted) != 1 || noted[0] != "key.backup_rotated" {
		t.Fatalf("audit note %v", noted)
	}
	// The audit check was given the restore lines, which is what a system.restore row is judged against.
	in := r.env.Audit.(*fakeAudit).input
	if strings.Count(in, `"kind":"restore"`) != 2 || !strings.Contains(in, `"head_id":9`) {
		t.Fatalf("audit-verify input %q", in)
	}
}

// Every refusal comes before anything changes: no plan, no new key in force, the repository where it was.
func TestReinitRefusesAndChangesNothing(t *testing.T) {
	stranger, err := catalog.GenerateKey(randReader{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		do   func(r *rig, req *ReinitRequest)
		want string
		note bool // the refusal is the note itself
	}{
		{"a verify key that did not sign the chain", func(_ *rig, req *ReinitRequest) { req.VerifyKeys = []ed25519.PublicKey{stranger.Public()} }, "does not verify", false},
		// Mutation: the anchor is not passed on, so lines after it are trusted; here it would cut the second restore.
		{"a --last before the newest restore", func(r *rig, req *ReinitRequest) {
			chain, err := catalog.Verify([][]byte{catalogBytes(r.t, r.env.Paths.Repo)}, r.keys, nil)
			if err != nil {
				r.t.Fatal(err)
			}
			req.Last = &catalog.Anchor{N: chain.Lines[0].N, Hash: chain.Hashes[0]}
		}, "a restore line is missing", false},
		{"a database on a timeline no line leads to", func(r *rig, _ *ReinitRequest) { r.pg.timeline = "4" }, "a restore line is missing", false},
		{"a restore row with no line", func(r *rig, _ *ReinitRequest) { r.env.Audit = &fakeAudit{ok: false} }, "audit-verify", false},
		{"an audit check that did not run", func(r *rig, _ *ReinitRequest) { r.env.Audit = &fakeAudit{err: errors.New("down")} }, "did not run", false},
		{"another database", func(r *rig, _ *ReinitRequest) { r.pg.sys = "7000000000000000001" }, "another PostgreSQL system", false},
		{"an audit note that was not written", func(r *rig, req *ReinitRequest) {
			req.Group = func(context.Context) (int, error) { return -1, nil }
			r.env.Note = func(context.Context, string, map[string]string) error { return errors.New("down") }
		}, "audit note", true},
		// Mutation: the check of the mount table is removed. The swap then fails on a real server after its plan is saved, with every backup stopped.
		{"a repository that is a mount point", func(r *rig, _ *ReinitRequest) { r.env.Mounts = mountedAt(r.env.Paths.Repo) }, "mount point", false},
		{"a disk mounted inside the repository", func(r *rig, _ *ReinitRequest) {
			r.env.Mounts = mountedAt(filepath.Join(r.env.Paths.Repo, "wal"))
		}, "mount point", false},
		// Mutation: the comparison of recipients.txt with the old chain is removed, and a thief's recipient gets every new backup.
		{"recipients.txt changed after the last line", func(r *rig, _ *ReinitRequest) { otherRecipients(r) }, "not all of the old backups were encrypted to", false},
		// Mutation: only the newest line is compared. On a server that was broken into and kept running, the minute run has by then written the
		// thief's hash, and without --last the newest line agrees with the thief's file.
		{"recipients.txt changed and written into newer lines", func(r *rig, _ *ReinitRequest) {
			otherRecipients(r)
			r.appendLines(catalog.Line{Kind: catalog.KindGap, Reason: reinitGap})
		}, "not all of the old backups were encrypted to", false},
		// Mutation: the account is asked for after the audit note or after the plan, so a server whose account cannot be had is left with a row
		// that says the key was replaced, or with every backup stopped.
		{"a pull account that cannot be had", func(_ *rig, req *ReinitRequest) {
			req.Group = func(context.Context) (int, error) { return -1, errors.New("useradd failed") }
		}, "useradd failed", false},
		{"recipients.txt changed and the answer no", func(r *rig, req *ReinitRequest) {
			otherRecipients(r)
			req.ConfirmRecipients = func([]string, string) error { return errors.New("the answer was not yes") }
		}, "not yes", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := reinitRig(t)
			key, err := os.ReadFile(r.env.Paths.signKey())
			if err != nil {
				t.Fatal(err)
			}
			req := r.request()
			noted := 0
			r.env.Note = func(context.Context, string, map[string]string) error { noted++; return nil }
			c.do(r, &req)
			// After the case is set up, which may itself write lines.
			before := catalogBytes(t, r.env.Paths.Repo)
			// Mutation: the account is made or set right before the refusals and the question, so a run that changed nothing gave a disabled one
			// its login back.
			if req.Group == nil {
				req.Group = func(context.Context) (int, error) {
					t.Error("a refused run asked for the pull account")
					return -1, nil
				}
			}
			if _, err := r.env.Reinit(testCtx(), req); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			after, err := os.ReadFile(r.env.Paths.signKey())
			if err != nil || !bytes.Equal(after, key) || !bytes.Equal(catalogBytes(t, r.env.Paths.Repo), before) {
				t.Fatal("the key or the catalog changed")
			}
			// Mutation: the note is written before the refusals, and the admin log says the key was being replaced.
			if !c.note && noted != 0 {
				t.Fatalf("a refused run wrote %d audit notes", noted)
			}
			for _, p := range []string{r.env.Paths.reinitPath(), r.env.Paths.retiredName(1), r.env.Paths.reinitStaging()} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s was made: %v", filepath.Base(p), err)
				}
			}
		})
	}
}

// A run stopped at any step is finished by the next one, and meanwhile no writer of this host writes a line. Each case leaves the disk as a
// kill at that step does, by making the parts of the run before it.
func TestReinitStoppedAtEachStepIsFinishedByTheNext(t *testing.T) {
	ctx := testCtx()
	planned := func(t *testing.T, r *rig) reinitState {
		t.Helper()
		rc, err := r.env.loadRecipients()
		if err != nil {
			t.Fatal(err)
		}
		st, err := r.env.planReinit(ctx, r.request(), rc)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	built := func(t *testing.T, r *rig) reinitState {
		t.Helper()
		st := planned(t, r)
		rc, err := r.env.loadRecipients()
		if err != nil {
			t.Fatal(err)
		}
		if err := r.env.buildNewRepo(ctx, &st, rc, -1); err != nil {
			t.Fatal(err)
		}
		st.Phase = reinitSwap
		if err := r.env.saveReinit(st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		stop func(t *testing.T, r *rig)
	}{
		{"after the plan", func(t *testing.T, r *rig) { planned(t, r) }},
		{"in the middle of the new catalog", func(t *testing.T, r *rig) {
			st := planned(t, r)
			rc, err := r.env.loadRecipients()
			must(t, err)
			writes := 0
			r.env.writeFile = func(f *os.File, b []byte) (int, error) {
				if writes++; writes == 2 {
					return 0, errors.New("disk full")
				}
				return f.Write(b)
			}
			if err := r.env.buildNewRepo(ctx, &st, rc, -1); err == nil {
				t.Fatal("the second line was to fail")
			}
			r.env.writeFile = nil
		}},
		{"with the new repository built", func(t *testing.T, r *rig) { built(t, r) }},
		{"with the old repository moved", func(t *testing.T, r *rig) {
			st := built(t, r)
			must(t, os.Rename(r.env.Paths.Repo, st.Retired))
		}},
		{"with the new repository in place and the old key still there", func(t *testing.T, r *rig) {
			st := built(t, r)
			must(t, os.Rename(r.env.Paths.Repo, st.Retired))
			must(t, os.Rename(r.env.Paths.reinitStaging(), r.env.Paths.Repo))
		}},
		{"with the key in place", func(t *testing.T, r *rig) {
			st := built(t, r)
			must(t, os.Rename(r.env.Paths.Repo, st.Retired))
			must(t, os.Rename(r.env.Paths.reinitStaging(), r.env.Paths.Repo))
			must(t, os.Rename(r.env.Paths.signKeyNew(), r.env.Paths.signKey()))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := reinitRig(t)
			old := catalogBytes(t, r.env.Paths.Repo)
			c.stop(t, r)
			// Mutation: writer() does not look at reinit.json. The minute run would then write a line into whatever is at the path: a first line with
			// no restore values into an empty one, or a line of the old key after the new chain.
			if _, err := r.env.writer(); !errors.Is(err, ErrReinitOpen) {
				t.Fatalf("a writer while it is unfinished: %v", err)
			}
			r.queue("000000030000000000000008", "queued")
			if _, err := r.env.WALRun(ctx); !errors.Is(err, ErrReinitOpen) {
				t.Fatalf("the minute run: %v", err)
			}
			if _, err := r.env.Init(ctx, r.recips, -1); !errors.Is(err, ErrReinitOpen) {
				t.Fatalf("backup init: %v", err)
			}
			// The second run asks nothing of the flags: a key that opens nothing would be refused by a run that judged again.
			res, err := r.env.Reinit(ctx, ReinitRequest{})
			if err != nil || res.BaseErr != nil || !res.Resumed {
				t.Fatalf("%+v %v", res, err)
			}
			checkNewRepository(t, r, res, old, r.keys)
		})
	}
}

// mountedAt is a mount table that names one directory. The backslashes and spaces are written as the kernel writes them.
func mountedAt(dir string) func() ([]byte, error) {
	if real, err := filepath.EvalSymlinks(filepath.Dir(dir)); err == nil {
		dir = filepath.Join(real, filepath.Base(dir))
	}
	escaped := strings.NewReplacer(`\`, `\134`, " ", `\040`).Replace(dir)
	return func() ([]byte, error) { return []byte("41 22 8:17 / " + escaped + " rw - ext4 /dev/sdb1 rw\n"), nil }
}

// otherRecipients writes a recipients.txt that no line of the chain was encrypted to, as a thief with root would.
func otherRecipients(r *rig) {
	r.t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.env.SetRecipients([]byte(id.Recipient().String() + "\n")); err != nil {
		r.t.Fatal(err)
	}
}

// The owner who changed the recipients says so, and the run goes on; both fingerprints are shown. Mutation: the answer yes is refused as well.
func TestReinitTakesChangedRecipientsAfterTheYes(t *testing.T) {
	r := reinitRig(t)
	before, err := r.env.loadRecipients()
	if err != nil {
		t.Fatal(err)
	}
	otherRecipients(r)
	now, err := r.env.loadRecipients()
	if err != nil || now.Hash == before.Hash {
		t.Fatalf("the recipients did not change: %v", err)
	}
	var asked []string
	req := r.request()
	req.ConfirmRecipients = func(was []string, is string) error {
		asked = append(append(asked, was...), is)
		return nil
	}
	res, err := r.env.Reinit(testCtx(), req)
	if err != nil || res.BaseErr != nil || res.Recipients != seal.Fingerprint(now.Hash) {
		t.Fatalf("%+v %v", res, err)
	}
	if want := []string{seal.Fingerprint(before.Hash), seal.Fingerprint(now.Hash)}; !reflect.DeepEqual(asked, want) {
		t.Fatalf("asked %q, want %q", asked, want)
	}
}

// recipients.txt is read again by the run that finishes a stopped one, so a change in between is asked about. Mutation: the hash of the plan is
// not kept or not compared.
func TestReinitAsksWhenTheRecipientsChangeBetweenTwoRuns(t *testing.T) {
	r := reinitRig(t)
	rc, err := r.env.loadRecipients()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.planReinit(testCtx(), r.request(), rc); err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// Written as a thief with root would write it, past the command that does it.
	if err := os.WriteFile(r.env.Paths.recipients(), []byte(id.Recipient().String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.Reinit(testCtx(), ReinitRequest{}); err == nil || !strings.Contains(err.Error(), "not all of the old backups were encrypted to") {
		t.Fatalf("%v", err)
	}
	if !r.env.ReinitOpen() {
		t.Fatal("the refused run dropped the plan")
	}
}

// A base that fails after the swap leaves a whole repository that the writers may use; the next run takes the base and ends it.
func TestReinitBaseFailureIsFinishedLater(t *testing.T) {
	r := reinitRig(t)
	old := catalogBytes(t, r.env.Paths.Repo)
	r.pg.manSys = "1"
	res, err := r.env.Reinit(testCtx(), r.request())
	if err != nil || res.BaseErr == nil {
		t.Fatalf("%+v %v", res, err)
	}
	if r.env.ReinitOpen() {
		t.Fatal("the writers stay shut over a base that failed, so no WAL would be archived")
	}
	// Mutation: no gap line opens the new chain, and nothing asks for the base again.
	r.now = r.now.Add(2 * time.Hour)
	if rep, err := r.env.WALRun(testCtx()); err != nil || !rep.NeedBase {
		t.Fatalf("the minute run does not ask for the base: %+v %v", rep, err)
	}
	r.pg.manSys = ""
	again, err := r.env.Reinit(testCtx(), ReinitRequest{})
	if err != nil || again.BaseErr != nil || !again.Resumed || again.VerifyPub != res.VerifyPub {
		t.Fatalf("%+v %v", again, err)
	}
	// Still the one retired repository: the second run did not move the new one aside.
	checkNewRepository(t, r, again, old, r.keys)
	// A run after a finished one is a new one: the chain is judged again, and the repository moves to the next name.
	r.pg.timeline = "3"
	third, err := r.env.Reinit(testCtx(), ReinitRequest{VerifyKeys: newKeys(t, again)})
	if err != nil || third.Resumed || third.Retired != r.env.Paths.retiredName(2) {
		t.Fatalf("%+v %v", third, err)
	}
}

// A base that another run took ends the earlier `init --new`, so a later one is judged and moves the repository again.
func TestReinitAfterABaseTakenElsewhereStartsAgain(t *testing.T) {
	r := reinitRig(t)
	r.pg.manSys = "1"
	res, err := r.env.Reinit(testCtx(), r.request())
	if err != nil || res.BaseErr == nil {
		t.Fatalf("%+v %v", res, err)
	}
	r.pg.manSys = ""
	r.now = r.now.Add(time.Hour)
	if _, err := r.env.BaseRecorded(testCtx()); err != nil {
		t.Fatal(err)
	}
	next, err := r.env.Reinit(testCtx(), ReinitRequest{VerifyKeys: newKeys(t, res)})
	if err != nil || next.Resumed || next.Retired != r.env.Paths.retiredName(2) {
		t.Fatalf("%+v %v", next, err)
	}
}

func rowOf(t *testing.T, e audit.SystemRestore) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --no-chain signs what the database's rows say, after the typed yes, and nothing without it. The rows here are made from the audit event
// itself, so a field renamed there is caught.
func TestReinitWithoutAChainSignsTheRowsAfterTheYes(t *testing.T) {
	promoted := time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)
	rows := []string{rowOf(t, audit.SystemRestore{
		To: promoted.Add(-time.Hour).Unix(), StaleFacts: audit.RestoreReasonMistake, ClosingOnly: audit.RestoreReasonNone, Undelete: audit.RestoreReasonTest,
		ClickHouse: true, Timeline: 2, Parent: 1, ForkLSNHi: 1, ForkLSNLo: 0xAB000028, StoppedAt: promoted.Add(-30 * time.Minute).Unix(), PromotedAt: promoted.Unix(),
		HeadID: 7, CutHeadID: 8, CutHead: audit.HashPrint("abcdef01"), Secrets: true, SkipClickHouse: true,
	})}
	want := catalog.RestoreInfo{
		To: "2026-12-01T07:30:00Z", Flags: []string{"stale-facts", "undelete", "clickhouse", "secrets", "skip-clickhouse"}, Timeline: 2, Parent: 1,
		ForkLSN: "1/AB000028", StoppedAt: "2026-12-01T08:00:00Z", PromotedAt: "2026-12-01T08:30:00Z", HeadID: 7,
	}
	for _, c := range []struct {
		name    string
		confirm func(string, []catalog.RestoreInfo) error
	}{
		{"no way to ask", nil},
		{"the answer was no", func(string, []catalog.RestoreInfo) error { return errors.New("not yes") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.pg.timeline, r.pg.restoreRows = "2", rows
			noted := 0
			r.env.Note = func(context.Context, string, map[string]string) error { noted++; return nil }
			before := catalogBytes(t, r.env.Paths.Repo)
			// Mutation: the plan is saved before the question, and the next run goes on without asking.
			if _, err := r.env.Reinit(testCtx(), ReinitRequest{NoChain: true, Confirm: c.confirm}); err == nil {
				t.Fatal("it went on without a yes")
			}
			if _, err := os.Lstat(r.env.Paths.reinitPath()); !errors.Is(err, os.ErrNotExist) || !bytes.Equal(catalogBytes(t, r.env.Paths.Repo), before) {
				t.Fatal("something changed")
			}
			// Mutation: the note is written before the typed yes.
			if noted != 0 {
				t.Fatalf("a declined run wrote %d audit notes", noted)
			}
		})
	}
	r := newRig(t)
	r.pg.timeline, r.pg.restoreRows = "2", rows
	// The chain is gone, and the key with it.
	if err := os.Remove(r.env.Paths.signKey()); err != nil {
		t.Fatal(err)
	}
	var shown []catalog.RestoreInfo
	var fingerprint string
	res, err := r.env.Reinit(testCtx(), ReinitRequest{NoChain: true, Confirm: func(recipients string, got []catalog.RestoreInfo) error {
		fingerprint, shown = recipients, got
		return nil
	}})
	if err != nil || res.BaseErr != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if !reflect.DeepEqual(shown, []catalog.RestoreInfo{want}) {
		t.Fatalf("shown %+v", shown)
	}
	// Mutation: the owner is not told which recipients the new backups open for.
	rc, err := r.env.loadRecipients()
	if err != nil || fingerprint != seal.Fingerprint(rc.Hash) || res.Recipients != fingerprint {
		t.Fatalf("fingerprint %q, result %q: %v", fingerprint, res.Recipients, err)
	}
	var signed []catalog.RestoreInfo
	for _, l := range r.lines() {
		if l.Kind == catalog.KindRestore {
			signed = append(signed, *l.Restore)
		}
	}
	if !reflect.DeepEqual(signed, shown) {
		t.Fatalf("signed %+v", signed)
	}
}

// A row that the lines would not lead to the database's timeline is refused too: the audit log has lost the row of the newest restore.
func TestReinitWithoutAChainHoldsTheTimeline(t *testing.T) {
	r := newRig(t)
	r.pg.timeline = "3"
	r.pg.restoreRows = []string{rowOf(t, audit.SystemRestore{Timeline: 2, Parent: 1, StoppedAt: 100, PromotedAt: 200})}
	_, err := r.env.Reinit(testCtx(), ReinitRequest{NoChain: true, Confirm: func(string, []catalog.RestoreInfo) error { return nil }})
	if err == nil || !strings.Contains(err.Error(), "a restore line is missing") {
		t.Fatalf("%v", err)
	}
}

// A server that lost sign.key cannot go on with its chain: a new key would sign a line no verify.pub leads to. Mutation: `init` makes one anyway.
func TestInitRefusesARepositoryWhoseKeyIsGone(t *testing.T) {
	r := reinitRig(t)
	if err := os.Remove(r.env.Paths.signKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.Init(testCtx(), r.recips, -1); err == nil || !strings.Contains(err.Error(), "--new") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Lstat(r.env.Paths.signKey()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key was made: %v", err)
	}
	// And `init --new` with the owner's key is the way on.
	res, err := r.env.Reinit(testCtx(), r.request())
	if err != nil || res.BaseErr != nil || res.Restores != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}
