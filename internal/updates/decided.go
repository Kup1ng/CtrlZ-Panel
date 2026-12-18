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
// accept whose signed bundle could not be published yet. The held note goes either way, because the decision ended the wait. Only a `held`
// last_error is cleared; a failure code is the source's and stays, and so does the try, the success and the failure count: a decision is
// not a try of the class, as a rollback is not.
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
			if st.LastError == string(CodeHeld) {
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
