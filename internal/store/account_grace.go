package store

import "time"

// The date a person is told before a deletion comes from here and not from the clock of their device: the grace is counted on the
// database clock (p7-admin-ops 5.11), and a device a month off would promise a day that is not true. The length itself is written
// only in ctrlz.account_grace().
const qDeleteUndoUntil = `SELECT now() + ctrlz.account_grace() FROM ctrlz.tenants WHERE id = $1`

// DeleteUndoUntil is the last moment an account deleted now could be brought back.
func (t Tx) DeleteUndoUntil() (time.Time, error) {
	var at time.Time
	if err := t.tx.QueryRow(t.ctx, qDeleteUndoUntil, t.tenant).Scan(&at); err != nil {
		return time.Time{}, sanitize(err)
	}
	return at, nil
}
