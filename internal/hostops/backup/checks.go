package backup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Checks are the results of the checks that run less often than the status row is written: the nightly `verify`, the audit-chain check and
// the head step. They live in a small file of the host (state/checks.json) so the status row of the next five minutes can say what the last
// one found. A field is a time and a flag; nothing in it is a name of a file or a value of a row.
type Checks struct {
	VerifyAt     string `json:"verify_at,omitempty"`
	VerifyOK     *bool  `json:"verify_ok,omitempty"`
	AuditAt      string `json:"audit_at,omitempty"`
	AuditOK      *bool  `json:"audit_ok,omitempty"`
	HeadUnsigned bool   `json:"head_unsigned,omitempty"`
	// RetentionHeld says the last retention run held back because the clock and the catalog disagree (retention.go).
	RetentionHeld bool `json:"retention_held,omitempty"`
	// StatusAt and the like are the host's own pacing: when the status row, the secrets check and the head line were last written.
	StatusAt string `json:"status_at,omitempty"`
}

func (e *Env) checksPath() string { return filepath.Join(e.Paths.Ops, "checks.json") }

// LoadChecks reads the file; a missing or damaged one is an empty set of results, which the status row shows as "not run yet".
func (e *Env) LoadChecks() Checks {
	var c Checks
	if b, err := readSmall(e.checksPath(), 4096); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	return c
}

// UpdateChecks changes the file under the catalog lock, so the `wal` run and the nightly run do not write over each other.
func (e *Env) UpdateChecks(ctx context.Context, change func(*Checks)) error {
	// The directory first: the lock file lives in it, and a run before `backup init` is the first to need either.
	if err := os.MkdirAll(e.Paths.Ops, 0o700); err != nil {
		return err
	}
	release, err := e.Lock.Lock(ctx)
	if err != nil {
		return err
	}
	defer release()
	c := e.LoadChecks()
	change(&c)
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(e.checksPath(), append(b, '\n'), 0o600)
}

func flag(b bool) *bool { return &b }

// NoteVerify keeps the result of a verify.
func (e *Env) NoteVerify(ctx context.Context, ok bool) error {
	now := e.Now().UTC().Format(catalog.TimeLayout)
	return e.UpdateChecks(ctx, func(c *Checks) { c.VerifyAt, c.VerifyOK = now, flag(ok) })
}

// NoteAudit keeps the result of an audit-verify.
func (e *Env) NoteAudit(ctx context.Context, ok bool) error {
	now := e.Now().UTC().Format(catalog.TimeLayout)
	return e.UpdateChecks(ctx, func(c *Checks) { c.AuditAt, c.AuditOK = now, flag(ok) })
}
