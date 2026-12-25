package store

import (
	"time"

	"github.com/google/uuid"
)

// ProfileProblem is a profile the compiler could not compile: the last change to it has not reached the nodes. It is derived
// data, written by the compiler and read by the tenant.
type ProfileProblem struct {
	ProfileID uuid.UUID
	// Reason is one of compiler.ProfileReason.
	Reason string
	// Suffix is set for wildcard_suffix only: the suffix of the tenant's own rules that holds too many of them.
	Suffix string
	// Since is when the profile first failed for this reason; a write does not read it.
	Since time.Time
}

const (
	qProfileProblems = `SELECT profile_id, reason, suffix, since FROM ctrlz.profile_compile_problems WHERE tenant_id = $1 ORDER BY profile_id`

	// since stands while the reason does: it is what tells the user for how long their changes have not reached the nodes. A
	// profile deleted since the compile read it fails the foreign key, and the next pass of the tenant no longer names it.
	qProfileProblemPut = `INSERT INTO ctrlz.profile_compile_problems AS x (tenant_id, profile_id, reason, suffix)
VALUES ($1, $2, $3, nullif($4, ''))
ON CONFLICT (tenant_id, profile_id) DO UPDATE SET reason = EXCLUDED.reason, suffix = EXCLUDED.suffix,
  since = CASE WHEN x.reason = EXCLUDED.reason THEN x.since ELSE EXCLUDED.since END`

	qProfileProblemDelete = `DELETE FROM ctrlz.profile_compile_problems WHERE tenant_id = $1 AND profile_id = $2`
)

// ProfileProblems lists the tenant's compile problems.
func (t Tx) ProfileProblems() ([]ProfileProblem, error) {
	rows, err := t.tx.Query(t.ctx, qProfileProblems, t.tenant)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []ProfileProblem
	for rows.Next() {
		var p ProfileProblem
		var suffix *string
		if err := rows.Scan(&p.ProfileID, &p.Reason, &suffix, &p.Since); err != nil {
			return nil, sanitize(err)
		}
		if suffix != nil {
			p.Suffix = *suffix
		}
		out = append(out, p)
	}
	return out, sanitize(rows.Err())
}

// ProfileProblemPut stores the problem of one profile of the tenant. Only the compiler's role may.
func (t Tx) ProfileProblemPut(p ProfileProblem) error {
	_, err := t.tx.Exec(t.ctx, qProfileProblemPut, t.tenant, p.ProfileID, p.Reason, p.Suffix)
	return sanitize(err)
}

// ProfileProblemDelete drops the problem of one profile: it compiled, or nothing uses it. Only the compiler's role may.
func (t Tx) ProfileProblemDelete(profile uuid.UUID) error {
	_, err := t.tx.Exec(t.ctx, qProfileProblemDelete, t.tenant, profile)
	return sanitize(err)
}
