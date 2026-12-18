package store

import (
	"context"
	"time"
)

// This file is the reader of restore_state and the one write the compiler may make to it (p7-admin-ops 9.8, migration 0139).
//
// A restore, as a superuser, sets log_restart_wanted and the head floor and empties the log. From then on three roles look at
// the row and only one writes it: the hub reads the flag to refuse a Control stream and GetHead while the log waits for its
// restart, the compiler reads it before it reads an outbox row and clears it in the transaction that writes the new log, and the
// admin reads it for the pages. The grants (hub S, compiler S U(log_restart_wanted), admin S) are the whole of that.

// RestoreState is the one row of restore_state.
type RestoreState struct {
	// LogRestartWanted is set by a restore and cleared by the compiler's restart, in the transaction that writes the new log.
	LogRestartWanted bool
	// HeadFloor is the greatest log sequence the restore knows a node may hold; the new log starts above it. Nil before any restore.
	HeadFloor *uint64
	// RestoredTo is the moment the last restore went to, nil before any restore.
	RestoredTo *time.Time
}

const qRestoreStateRead = `SELECT log_restart_wanted, head_floor, restored_to FROM ctrlz.restore_state WHERE singleton`

// A row lock and not a plain read: two compilers that both believe they hold the lease (a pass longer than the lease) meet here, and
// the second must see the flag the first cleared.
const qRestoreStateLock = `SELECT log_restart_wanted, head_floor, restored_to FROM ctrlz.restore_state WHERE singleton` + lockUpdate

func scanRestoreState(row interface{ Scan(...any) error }) (RestoreState, error) {
	var (
		st    RestoreState
		floor *int64
	)
	if err := row.Scan(&st.LogRestartWanted, &floor, &st.RestoredTo); err != nil {
		return RestoreState{}, sanitize(err)
	}
	if floor != nil && *floor >= 0 {
		v := uint64(*floor)
		st.HeadFloor = &v
	}
	return st, nil
}

// RestoreStateRead reads the row.
func (g GlobalTx) RestoreStateRead() (RestoreState, error) {
	return scanRestoreState(g.tx.QueryRow(g.ctx, qRestoreStateRead))
}

// RestoreStateLock reads the row and keeps its lock until the transaction ends. Only a role that may update it (the compiler) can
// call it.
func (g GlobalTx) RestoreStateLock() (RestoreState, error) {
	return scanRestoreState(g.tx.QueryRow(g.ctx, qRestoreStateLock))
}

const qCompilerRestartClear = `UPDATE ctrlz.restore_state SET log_restart_wanted = false WHERE singleton`

// CompilerRestartClear ends the wait for the log restart. It is called in the transaction that wrote the new log and nowhere else, so
// the flag and the log are never apart.
func (g GlobalTx) CompilerRestartClear() error {
	_, err := g.tx.Exec(g.ctx, qCompilerRestartClear)
	return sanitize(err)
}

// HubLogRestartWanted says whether the log waits for its restart. It is a read on the pool it is called on and a read of one row; the
// hub puts a short memory in front of it (internal/hub restartGate), since a node asks for the head every few seconds.
func (s *Store) HubLogRestartWanted(ctx context.Context) (wanted bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		st, err := g.RestoreStateRead()
		wanted = st.LogRestartWanted
		return err
	})
	return wanted, err
}
