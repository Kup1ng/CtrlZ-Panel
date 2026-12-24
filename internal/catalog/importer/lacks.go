package importer

import (
	"context"
	"io"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// lacksOf is the number of 6.8: for a bootmortis or geosite/category-ir revision held as `uncompared`, how many import rows of the never-proxied list
// neither the new body nor the other import source's accepted revision gives. An accept by a person takes those rows away at the next build (9.1 item 4),
// and with the accepted revision's files gone there is no sample to show what that costs.
//
// Rows are matched by pattern alone, as 8-byte keys under the accept's key, so no pattern text is kept. The import is classified with an empty context:
// the deny lists are not loaded here. The number is therefore not exact, and it errs in both directions: a name a real build would drop still gives its
// pattern, so a row it matches counts as given and the number is a floor for what the deny lists now cover (it errs low); a row that only an Iranian
// service's import domain gives counts as lacking though it stays (it errs high). A person reads it as a floor of the first kind.
//
// nil is unknown, and never fails the run or changes the hold: a pass that cannot read, a context that ends, or an other source whose accepted revision
// has lost its files.
func (c *Catalog) lacksOf(ctx context.Context, in decideIn) *int64 {
	if in.eachNew == nil || len(in.key) != 16 {
		return nil
	}
	var k [16]byte
	copy(k[:], in.key)
	gives := map[uint64]struct{}{}
	give := func(e *parse.Entry) {
		row, outcome := check.ClassifyImport(e.Name.String(), check.ImportContext{})
		if outcome == check.ImportRow {
			gives[names.Hash64(k, []byte(row.Pattern))] = struct{}{}
		}
	}
	if err := in.eachNew(ctx, give); err != nil {
		return nil
	}
	for _, other := range importSources() {
		if other == in.src.ID {
			continue
		}
		osrc, ok := c.cfg.Reg.Get(other)
		if !ok {
			return nil
		}
		var rev store.CatalogRevision
		var has bool
		if err := c.do(ctx, func(tx Tx) (err error) {
			rev, has, err = tx.CatalogRevisionInState(other, revAccepted)
			return err
		}); err != nil {
			return nil
		}
		if !has {
			continue // no accepted revision gives no pattern
		}
		if !c.hasFiles(osrc, rev.SHA256) {
			return nil
		}
		files, err := c.openData(osrc, rev.SHA256)
		if err != nil {
			return nil
		}
		rs := make([]io.Reader, len(files))
		for i, f := range files {
			rs[i] = f
		}
		err = eachName(ctx, c.cfg.Reg, osrc, rs, give)
		for _, f := range files {
			_ = f.Close()
		}
		if err != nil {
			return nil
		}
	}
	var rows []store.CatalogNoRedirect
	if err := c.do(ctx, func(tx Tx) (err error) {
		rows, err = tx.CatalogNoRedirectAll()
		return err
	}); err != nil || ctx.Err() != nil {
		return nil
	}
	var n int64
	for _, r := range rows {
		if r.Origin != string(check.OriginImport) {
			continue
		}
		if _, ok := gives[names.Hash64(k, []byte(r.Pattern))]; !ok {
			n++
		}
	}
	return &n
}
