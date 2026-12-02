package catalogtest_test

import (
	"github.com/google/uuid"
)

// The tests in this file are the second round of the claim work. Each one fails
// if the function it guards is put back to its 0008 form; the mutation checks
// of the review did exactly that.

func (l *claimLab) attempts(claim uuid.UUID) (n, consumed int) {
	l.t.Helper()
	if err := l.h.super.QueryRow(l.h.ctx,
		"SELECT COALESCE(max(attempts), 0), count(consumed_at) FROM ctrlz.ip_proof_challenges WHERE claim_id = $1", claim).Scan(&n, &consumed); err != nil {
		l.t.Fatal(err)
	}
	return
}

func (l *claimLab) openMode() { l.exec("UPDATE ctrlz.system_settings SET registration_mode = 'open'") }

func (l *claimLab) closedMode() {
	l.exec("UPDATE ctrlz.system_settings SET registration_mode = 'closed'")
}
