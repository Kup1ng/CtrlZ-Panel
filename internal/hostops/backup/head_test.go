package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

func h64(c string) string { return strings.Repeat(c, 64) }

func (r *rig) heads() []catalog.Line { return r.lineKinds(catalog.KindHead) }

func TestHeadLineCarriesTheTwoHeads(t *testing.T) {
	r := newRig(t)
	r.pg.head = []string{"41", "900", h64("a")}
	r.pg.audit = map[int64]string{900: h64("a")}
	rep, err := r.env.HeadRun(testCtx())
	if err != nil || !rep.Written {
		t.Fatalf("%+v %v", rep, err)
	}
	hs := r.heads()
	if len(hs) != 1 || hs[0].Head.ConfigSeq != 41 || hs[0].Head.AuditID != 900 || hs[0].Head.AuditHash != h64("a") {
		t.Fatalf("%+v", hs)
	}
	if v := r.verify(); !v.OK() {
		t.Fatal(v.Problems)
	}
}

func TestHeadLineIsEveryFifteenMinutes(t *testing.T) {
	r := newRig(t)
	r.pg.head = []string{"1", "5", h64("b")}
	r.pg.audit = map[int64]string{5: h64("b")}
	if rep, _ := r.env.HeadRun(testCtx()); !rep.Written {
		t.Fatal("the first head is not written")
	}
	calls := r.pg.calls
	r.now = r.now.Add(HeadEvery - time.Second)
	if rep, _ := r.env.HeadRun(testCtx()); rep.Written || !rep.Skipped || r.pg.calls != calls {
		t.Fatalf("a head before 15 minutes asked the database: %+v", rep)
	}
	r.now = r.now.Add(time.Second)
	if rep, err := r.env.HeadRun(testCtx()); err != nil || !rep.Written {
		t.Fatalf("%+v %v", rep, err)
	}
	if len(r.heads()) != 2 {
		t.Fatalf("%d heads", len(r.heads()))
	}
}

// A chain rewritten in the past is never signed over: the head before it names a row and a hash the database must still have.
func TestHeadIsNotSignedOverARewrittenChain(t *testing.T) {
	r := newRig(t)
	r.pg.head = []string{"1", "5", h64("b")}
	r.pg.audit = map[int64]string{5: h64("b")}
	if rep, _ := r.env.HeadRun(testCtx()); !rep.Written {
		t.Fatal("setup")
	}
	r.now = r.now.Add(time.Hour)
	for name, audit := range map[string]map[int64]string{
		"the hash of that row changed": {5: h64("c"), 6: h64("d")},
		"the row is gone":              {6: h64("d")},
	} {
		r.pg.audit, r.pg.head = audit, []string{"2", "6", h64("d")}
		rep, err := r.env.HeadRun(testCtx())
		if err != nil || rep.Written || !rep.Unsigned {
			t.Fatalf("%s: %+v %v", name, rep, err)
		}
	}
	if len(r.heads()) != 1 {
		t.Fatal("a head was signed over a rewritten chain")
	}
	// A restore line that names the old head as cut makes the next head signable.
	w, err := r.env.writer()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := r.env.loadRecipients()
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Append(testCtx(), catalog.Line{
		Kind: catalog.KindRestore, SysID: testSys, Rcpt: rc.Hash,
		Restore: &catalog.RestoreInfo{Timeline: 2, Parent: 1, StoppedAt: "2026-12-01T09:00:00Z", PromotedAt: "2026-12-01T09:30:00Z", HeadID: 6, CutHeadID: 5, CutHeadHash: h64("b")},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.pg.audit = map[int64]string{6: h64("d")}
	if rep, err := r.env.HeadRun(testCtx()); err != nil || !rep.Written || rep.Unsigned {
		t.Fatalf("after the restore line: %+v %v", rep, err)
	}
}

func TestHeadWithAnEmptyAuditLogAndNoDatabase(t *testing.T) {
	r := newRig(t)
	r.pg.head = []string{"0", "0", ""}
	if rep, err := r.env.HeadRun(testCtx()); err != nil || !rep.Written {
		t.Fatalf("%+v %v", rep, err)
	}
	r.now = r.now.Add(time.Hour)
	r.pg.down = true
	if rep, err := r.env.HeadRun(testCtx()); err == nil || rep.Written {
		t.Fatalf("a head with no database: %+v %v", rep, err)
	}
	if len(r.heads()) != 1 {
		t.Fatal("a head line came from nowhere")
	}
	// The interval is kept in a file of the host, written only after a head was signed.
	if _, err := os.Stat(filepath.Join(r.env.Paths.Ops, "head.at")); err != nil {
		t.Fatal(err)
	}
}
