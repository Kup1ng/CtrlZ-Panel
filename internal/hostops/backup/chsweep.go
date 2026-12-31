package backup

import (
	"context"
	"errors"
)

// SweepStagedCH drops the staged ClickHouse tables of both kinds (`__restore` of a killed restore, `__rehearsal` of a killed rehearsal) whether or not
// they exist: `restore cleanup` and the nightly run call it, with the host lock held and no restore open, so nothing is using them (9.13 item 17). Only
// the two constant suffixes are ever dropped; a table of the live names is never touched.
func (e *Env) SweepStagedCH(ctx context.Context) error {
	st, ok := e.CH.(CHStager)
	if !ok {
		return nil
	}
	return errors.Join(st.DropStaged(ctx, CHSuffixRestore), st.DropStaged(ctx, CHSuffixRehearsal))
}
