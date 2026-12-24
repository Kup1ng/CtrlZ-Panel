// Package auditcheck is `ctrlz-admin audit-verify` (p7-admin-ops 9.4, 9.7): the walk of the audit chain that also holds it against the
// heads and the `restore` lines the host tool exports from its signed catalog. The chain alone cannot tell a rewrite from the original,
// because whoever rewrites rows can compute every later hash; a catalog head was signed outside the database, so a head the chain does not
// hold is the proof.
package auditcheck

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// RestoreAction is the action of the audit row that a restore writes after its catalog line (9.7).
const RestoreAction = "system.restore"

// Head is a verified `head` line of the catalog: an audit row id and its entry hash (hex).
type Head struct {
	ID   int64
	Hash string
}

// Restore is a verified `restore` line: HeadID is the highest audit id the replay kept, CutHeadID (0 when none) the newest head id that the
// restore cut off the chain.
type Restore struct {
	HeadID    int64
	CutHeadID int64
}

// Exports are what the host gives on standard input.
type Exports struct {
	Heads    []Head
	Restores []Restore
}

// Checker walks the chain in pages. It keeps only what the final judgement needs: the hash of each row a head names, and the head_id of
// each `system.restore` row, so a chain of millions of rows is not held in memory.
type Checker struct {
	prev     []byte
	rows     int64
	want     map[int64]bool // ids that some head names
	found    map[int64]string
	restores []restoreRow
}

type restoreRow struct {
	row    int64
	headID int64
	ok     bool
}

// NewChecker starts a walk that will judge ex.
func NewChecker(ex Exports) *Checker {
	c := &Checker{want: map[int64]bool{}, found: map[int64]string{}}
	for _, h := range ex.Heads {
		c.want[h.ID] = true
	}
	return c
}

// Feed checks the next page of rows, which must follow the previous one. A broken link or hash is a *audit.ChainError.
func (c *Checker) Feed(rows []store.AuditRow) error {
	prev, err := audit.VerifyChain(c.prev, rows)
	if err != nil {
		return err
	}
	c.prev = prev
	c.rows += int64(len(rows))
	for _, r := range rows {
		if c.want[r.ID] {
			c.found[r.ID] = hex.EncodeToString(r.EntryHash)
		}
		if r.Action == RestoreAction {
			c.restores = append(c.restores, restoreOf(r))
		}
	}
	return nil
}

func restoreOf(r store.AuditRow) restoreRow {
	var p struct {
		HeadID *json.Number `json:"head_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(r.Params))
	dec.UseNumber()
	rr := restoreRow{row: r.ID}
	if dec.Decode(&p) == nil && p.HeadID != nil {
		if n, err := p.HeadID.Int64(); err == nil && n > 0 {
			rr.headID, rr.ok = n, true
		}
	}
	return rr
}

// Rows is how many rows were walked.
func (c *Checker) Rows() int64 { return c.rows }

// TamperError is a head or a restore row that the chain does not account for. It names ids, never hashes.
type TamperError struct{ Reason string }

func (e *TamperError) Error() string { return "audit: " + e.Reason }

// Finish judges the exports against the walked chain. A head is accepted when the chain holds a row with its id and hash, or when its id
// is above the head_id and at most the cut_head_id of one `restore` line (the restore cut it off on purpose). A `system.restore` row is
// accepted only when a `restore` line names the same head_id: whoever rewrites the chain can write a row, and cannot sign a line.
func (c *Checker) Finish(ex Exports) error {
	for _, h := range ex.Heads {
		if got, ok := c.found[h.ID]; ok && got == h.Hash {
			continue
		}
		cut := false
		for _, r := range ex.Restores {
			if h.ID > r.HeadID && h.ID <= r.CutHeadID {
				cut = true
				break
			}
		}
		if !cut {
			return &TamperError{Reason: fmt.Sprintf("the head at row %d is not in the chain and no restore cut it", h.ID)}
		}
	}
	lines := map[int64]bool{}
	for _, r := range ex.Restores {
		lines[r.HeadID] = true
	}
	for _, r := range c.restores {
		if !r.ok || !lines[r.headID] {
			return &TamperError{Reason: fmt.Sprintf("the system.restore row %d has no restore line", r.row)}
		}
	}
	return nil
}

// Wire forms of the lines on standard input, one JSON object per line. A form the closed shape does not accept is an error, so a mistake in
// the host tool is a failed check and never a pass.
type wireLine struct {
	Kind        string `json:"kind"`
	AuditID     int64  `json:"audit_id"`
	AuditHash   string `json:"audit_hash"`
	HeadID      int64  `json:"head_id"`
	CutHeadID   int64  `json:"cut_head_id"`
	CutHeadHash string `json:"cut_head_hash"`
}

// MaxExportLines bounds the input: the catalog keeps a head every 15 minutes for 70 days, so a few thousand lines is the whole.
const MaxExportLines = 50000

// ParseExports reads the lines.
func ParseExports(b []byte) (Exports, error) {
	var ex Exports
	n := 0
	for _, raw := range bytes.Split(b, []byte{'\n'}) {
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 {
			continue
		}
		if n++; n > MaxExportLines {
			return Exports{}, errors.New("audit: too many export lines")
		}
		var w wireLine
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&w); err != nil {
			return Exports{}, errors.New("audit: an export line does not decode")
		}
		switch w.Kind {
		case "head":
			if w.AuditID < 0 || (w.AuditID > 0 && !isHash(w.AuditHash)) || (w.AuditID == 0 && w.AuditHash != "") {
				return Exports{}, errors.New("audit: a head line is not valid")
			}
			if w.AuditID > 0 { // a head over an empty audit log names no row
				ex.Heads = append(ex.Heads, Head{ID: w.AuditID, Hash: w.AuditHash})
			}
		case "restore":
			if w.HeadID < 0 || w.CutHeadID < 0 || (w.CutHeadID > 0 && !isHash(w.CutHeadHash)) {
				return Exports{}, errors.New("audit: a restore line is not valid")
			}
			ex.Restores = append(ex.Restores, Restore{HeadID: w.HeadID, CutHeadID: w.CutHeadID})
		default:
			return Exports{}, errors.New("audit: an export line has a kind that does not exist")
		}
	}
	return ex, nil
}

func isHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
