package app

import (
	"context"
	"log/slog"
	"sync"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
)

// codeCheck is the start check of p7-admin-ops 10.5 and 10.9 item 2, in the form store.Config.CodeCheck takes. The store reads
// schema_compat on every connection it opens and hands the two values here; the rule itself (the code of this binary against the
// floor, and the missing-table case for a build that carries the migration) is migrate.CheckCode, so a service, a console tool and a
// migrator cannot judge it differently.
//
// A refusal is logged once per process, with numbers only: a lazy pool (the database was down at start) asks again on every
// connection it tries, and a line per attempt would bury the one that tells an operator which release to install. A nil log is a tool
// that prints its own error.
func codeCheck(log *slog.Logger) func(ctx context.Context, minCode int64, present bool) error {
	var once sync.Once
	return func(ctx context.Context, minCode int64, present bool) error {
		err := migrate.CheckCode(ctx, func(context.Context) (int64, bool, error) { return minCode, present, nil })
		if err != nil && log != nil {
			once.Do(func() {
				log.Error("refusing to run: this release's code is below the floor of the schema",
					logattr.Int("code", int(migrate.Code())), logattr.Int("min_code", int(minCode)), logattr.Bool("floor_present", present))
			})
		}
		return err
	}
}
