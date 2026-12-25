package updates

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// SettleDecided writes into a class's row what a person's decision on its held content came to. The catalogue's request machinery calls the
// content's own importer for a geoip month (p6-catalog 10.2.1 item 9), and that importer answers with a Result of its own: the engine only
// sees the class row through its tries and its rollbacks, so without this call the page of the class would keep saying `held`, with the
// previous active_version, for a month nobody holds any more, until some later try imported a different month.
//
// version is the version the nodes are offered after an accept (the Activated result), or 0 when there is none to write: a reject, or an
// accept whose signed bundle could not be published yet. The held note goes either way, because the decision ended the wait; the one of a
// file no importer read is not that wait and stays (heldForAPerson). Only a `held` last_error is cleared; a failure code is the source's and
// stays, and so does the try, the success and the failure count: a decision is not a try of the class, as a rollback is not.
//
// failed is the code of an accept that committed the month but could not finish (the signed bundle was refused, no signing key): the nodes
// keep the old month, so this is a failed try of the class. Without it the row would go from `held` to clean and the failure would raise no
// alert until the importer's next pass succeeded, which it cannot while the cause stands. It is counted and alerted as any failed try is
// (the streak rules of alerts.go) and the active version is left as it was. Empty for a reject or a good accept.
func (e *Engine) SettleDecided(ctx context.Context, kind Kind, version uint64, failed Code) error {
	class, known := ClassOfKind(kind)
	spec, ok := specOf(class)
	if !known || !ok {
		return nil
	}
	now := e.now()
	err := e.db.Do(ctx, func(tx Tx) error {
		return e.editClassTx(tx, spec, func(st *store.UpdateClass) {
			if heldForAPerson(st) {
				st.LastError = ""
				st.AvailableNote = ""
			}
			if version > 0 {
				v := int64(version)
				st.ActiveVersion = &v
			}
			if failed != "" {
				*st = applyOutcome(spec, *st, outcome{code: failed}, now)
			}
		})
	})
	if err != nil {
		return err
	}
	if failed != "" {
		e.noteStreak(class, outcome{code: failed}, now)
	}
	return nil
}

// SettleRepaired tells the engine what the importer's own housekeeping found: version is the version the nodes are offered now when it
// published the active rows as a signed bundle, and 0 when it published nothing; waits says whether content of the class is still held for
// a person. With a version it is the other half of SettleDecided's failure: an accept whose publish was refused leaves the class
// failing with the code of PublishCode, and only the hourly repair of the importer can publish that month later. Without this call the row would keep
// the old active_version and its failure, and raise update_failed a day later for a class whose nodes already serve the new month, with
// no scheduled try to clear it while the source is unannounced (GEOW-r4-1, GEOW-r4-3).
//
// The version is always written. The failure is cleared only when it is a code of PublishCode (import_failed, or the root or grant that had
// ended and has been rotated since), the codes that say "the signed bundle was not published": another code (unreachable, a bad file) is the source's and the repair of an old bundle does not answer it. A cleared failure is
// a success of the class, so the streak ends and the alert closes with it.
//
// A held note goes when nothing waits. It is left behind when a person's decision was recorded and SettleDecided could not write the row
// (GEOW-r3-2), and nothing else would take it off before the next import. While something does wait, the note is the person's only sign of
// it and stays, whatever was repaired. So does the note of a file no importer read (heldForAPerson), about which waits says nothing.
func (e *Engine) SettleRepaired(ctx context.Context, kind Kind, version uint64, waits bool) error {
	class, known := ClassOfKind(kind)
	spec, ok := specOf(class)
	if !known || !ok || (version == 0 && waits) {
		return nil
	}
	now := e.now()
	cleared := false
	err := e.db.Do(ctx, func(tx Tx) error {
		cleared = false
		return e.editClassTx(tx, spec, func(st *store.UpdateClass) {
			if !waits && heldForAPerson(st) {
				st.LastError, st.AvailableNote = "", ""
			}
			if version == 0 {
				return
			}
			v := int64(version)
			st.ActiveVersion = &v
			if publishCode(Code(st.LastError)) {
				t := now
				st.Failures, st.LastError, st.LastOKAt = 0, "", &t
				st.State = stateOf(spec, *st, now)
				cleared = true
			}
		})
	})
	if err != nil {
		return err
	}
	if cleared {
		e.noteStreak(class, outcome{}, now)
	}
	return nil
}

// heldForAPerson says whether the row's held note is a wait that the importer's own tables can end, by a decision or by nothing being held any
// more. The note of a file staged with no importer is not: nothing read the file and the inbox copy is gone, so the note is the only sign that
// it must be uploaded again. A later try that succeeds still takes it off (applyOutcome).
func heldForAPerson(st *store.UpdateClass) bool {
	return st.LastError == string(CodeHeld) && st.AvailableNote != noteNoImporter
}
