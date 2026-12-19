package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// auditBrokenExit is the exit code `ctrlz-admin audit-verify` ends with when the chain fails its check (admincli.ExitAuditBroken). The
// host package does not import the admin command's package: the two meet at this number and at the closed lines of AuditExport.
const auditBrokenExit = 5

// AuditChecker asks the admin container to walk the audit chain against what the host exports. ok false with a nil error is the chain
// failing its check; an error is the check not running (the admin container is down), which says nothing about the chain.
type AuditChecker interface {
	Verify(ctx context.Context, in io.Reader) (ok bool, err error)
}

// AuditExport is what the host gives `audit-verify` on standard input (9.4, 9.7): every verified `head` line and every `restore` line
// of the catalog, one JSON object each. Only verified lines are given, so a forged line is never an argument for anything.
func AuditExport(lines []catalog.Line) []byte {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for _, l := range lines {
		switch {
		case l.Kind == catalog.KindHead && l.Head != nil:
			_ = enc.Encode(map[string]any{"kind": "head", "audit_id": l.Head.AuditID, "audit_hash": l.Head.AuditHash})
		case l.Kind == catalog.KindRestore && l.Restore != nil:
			m := map[string]any{"kind": "restore", "head_id": l.Restore.HeadID}
			if l.Restore.CutHeadID > 0 {
				m["cut_head_id"], m["cut_head_hash"] = l.Restore.CutHeadID, l.Restore.CutHeadHash
			}
			_ = enc.Encode(m)
		}
	}
	return out.Bytes()
}

// maxAuditExportLines keeps the input below what the admin command reads: heads are written every 15 minutes and kept 70 days, which is
// about 6,700 lines; the newest are the ones that matter.
const maxAuditExportLines = 20000

// AuditVerify runs the check over a verified chain and keeps the result for the status row. A check that could not run keeps the last
// result and is returned, so a down admin container is not told as a broken chain.
func (e *Env) AuditVerify(ctx context.Context, chain *catalog.Chain) (bool, error) {
	if e.Audit == nil {
		return false, errors.New("backup: no audit check is wired")
	}
	lines := chain.Lines
	var heads, restores []catalog.Line
	for _, l := range lines {
		switch l.Kind {
		case catalog.KindHead:
			heads = append(heads, l)
		case catalog.KindRestore:
			restores = append(restores, l)
		}
	}
	if len(heads) > maxAuditExportLines-len(restores) {
		heads = heads[len(heads)-(maxAuditExportLines-len(restores)):]
	}
	ok, err := e.Audit.Verify(ctx, bytes.NewReader(AuditExport(append(heads, restores...))))
	if err != nil {
		return false, err
	}
	return ok, errors.Join(e.NoteAudit(ctx, ok))
}

// Verify implements AuditChecker over the host-compose verb.
func (a AdminRecorder) Verify(ctx context.Context, in io.Reader) (bool, error) {
	_, err := a.Run.RunStdin(ctx, in, "sh", a.script(), a.adminVerb(), "audit-verify")
	if err == nil {
		return true, nil
	}
	if hostops.ExitCode(err) == auditBrokenExit {
		return false, nil
	}
	return false, errors.New("backup: audit-verify could not run")
}
