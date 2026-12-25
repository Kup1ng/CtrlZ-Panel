package auditcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// chain builds n valid rows; the rows named in params carry that JSON.
func chain(t *testing.T, n int, params map[int]string, actions map[int]string) []store.AuditRow {
	t.Helper()
	var rows []store.AuditRow
	var prev []byte
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		act := "admin.login"
		if a, ok := actions[i]; ok {
			act = a
		}
		p := "{}"
		if s, ok := params[i]; ok {
			p = s
		}
		canon, err := audit.Canonical(at, uuid.Nil, act, "", []byte(p), netip.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		h.Write(prev)
		h.Write(canon)
		sum := h.Sum(nil)
		rows = append(rows, store.AuditRow{ID: int64(i), At: at, Action: act, Params: []byte(p), PrevHash: prev, EntryHash: sum})
		prev = sum
		at = at.Add(time.Minute)
	}
	return rows
}

func hash(r store.AuditRow) string { return hex.EncodeToString(r.EntryHash) }

func run(t *testing.T, rows []store.AuditRow, ex Exports) error {
	t.Helper()
	c := NewChecker(ex)
	for i := 0; i < len(rows); i += 3 { // pages of three, so the carry of the previous hash is exercised
		j := min(i+3, len(rows))
		if err := c.Feed(rows[i:j]); err != nil {
			return err
		}
	}
	return c.Finish(ex)
}

func TestAHeadInTheChainPasses(t *testing.T) {
	rows := chain(t, 8, nil, nil)
	ex := Exports{Heads: []Head{{ID: 4, Hash: hash(rows[3])}, {ID: 8, Hash: hash(rows[7])}}}
	if err := run(t, rows, ex); err != nil {
		t.Fatal(err)
	}
}

// A chain rewritten in the past, with every later hash made again, is a valid chain: the signed head is what gives it away.
func TestARewrittenChainFailsAgainstTheSignedHead(t *testing.T) {
	orig := chain(t, 8, nil, nil)
	forged := chain(t, 8, map[int]string{3: `{"changed":true}`}, nil)
	ex := Exports{Heads: []Head{{ID: 8, Hash: hash(orig[7])}}}
	var te *TamperError
	if err := run(t, forged, ex); !errors.As(err, &te) {
		t.Fatalf("a rewritten chain passed: %v", err)
	}
}

func TestAHeadAboveAShortenedChainFails(t *testing.T) {
	rows := chain(t, 8, nil, nil)
	ex := Exports{Heads: []Head{{ID: 8, Hash: hash(rows[7])}}}
	if err := run(t, rows[:6], ex); err == nil {
		t.Fatal("a cut end of the chain passed")
	}
}

func TestARestoreCutAcceptsTheHeadsItCut(t *testing.T) {
	rows := chain(t, 6, map[int]string{6: `{"head_id":4}`}, map[int]string{6: RestoreAction})
	ex := Exports{
		Heads:    []Head{{ID: 4, Hash: hash(rows[3])}, {ID: 9, Hash: strings.Repeat("a", 64)}, {ID: 12, Hash: strings.Repeat("b", 64)}},
		Restores: []Restore{{HeadID: 4, CutHeadID: 12}},
	}
	if err := run(t, rows, ex); err != nil {
		t.Fatal(err)
	}
	// A head above the cut is not covered.
	ex.Heads = append(ex.Heads, Head{ID: 13, Hash: strings.Repeat("c", 64)})
	if err := run(t, rows, ex); err == nil {
		t.Fatal("a head above the cut passed")
	}
	// Nor is one at or below the kept head that the chain lacks.
	ex.Heads = []Head{{ID: 4, Hash: strings.Repeat("d", 64)}}
	if err := run(t, rows, ex); err == nil {
		t.Fatal("a head with the wrong hash at the kept id passed")
	}
}

func TestASystemRestoreRowWithoutItsLineIsTampering(t *testing.T) {
	rows := chain(t, 5, map[int]string{5: `{"head_id":3}`}, map[int]string{5: RestoreAction})
	if err := run(t, rows, Exports{}); err == nil {
		t.Fatal("a forged system.restore row passed")
	}
	if err := run(t, rows, Exports{Restores: []Restore{{HeadID: 3}}}); err != nil {
		t.Fatal(err)
	}
	// A row that names no head_id cannot be matched to any line.
	rows = chain(t, 5, nil, map[int]string{5: RestoreAction})
	if err := run(t, rows, Exports{Restores: []Restore{{HeadID: 3}}}); err == nil {
		t.Fatal("a system.restore row without a head_id passed")
	}
}

func TestABrokenLinkIsAChainError(t *testing.T) {
	rows := chain(t, 6, nil, nil)
	rows[3].EntryHash = make([]byte, 32)
	var ce *audit.ChainError
	if err := run(t, rows, Exports{}); !errors.As(err, &ce) || ce.Row != 4 {
		t.Fatalf("%v", err)
	}
}

func TestParseExports(t *testing.T) {
	h := strings.Repeat("a", 64)
	ex, err := ParseExports([]byte(`{"kind":"head","audit_id":5,"audit_hash":"` + h + `"}` + "\n\n" +
		`{"kind":"head","audit_id":0}` + "\n" +
		`{"kind":"restore","head_id":3,"cut_head_id":9,"cut_head_hash":"` + h + `"}` + "\n"))
	if err != nil || len(ex.Heads) != 1 || len(ex.Restores) != 1 || ex.Restores[0].CutHeadID != 9 {
		t.Fatalf("%+v %v", ex, err)
	}
	for _, bad := range []string{
		`{"kind":"other"}`, `{"kind":"head","audit_id":5,"audit_hash":"zz"}`, `{"kind":"head","audit_id":-1}`, `not json`,
		`{"kind":"head","audit_id":5,"audit_hash":"` + h + `","extra":1}`, `{"kind":"restore","head_id":3,"cut_head_id":4}`,
		`{"kind":"head","audit_id":0,"audit_hash":"` + h + `"}`,
	} {
		if _, err := ParseExports([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
