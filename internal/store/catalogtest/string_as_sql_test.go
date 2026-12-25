package catalogtest_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestStringRunningFunctionsStayClosedAndTheSafeOverloadStaysOpen is the second half of T-535 (P6 9.8).
// The refusals of every login role are probes of TestNoLoginRoleHoldsTheAuditChainOrWatchesOthers.
// Here: ts_rewrite(tsquery, tsquery, tsquery), which runs no string, still works for the roles that
// take requests (the family names one overload and not the function), and each way the family can be
// opened again is reported by check 30, which is what makes the migrate step refuse an installed
// database that repair.sh has not been run on.
func TestStringRunningFunctionsStayClosedAndTheSafeOverloadStaysOpen(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, role := range loginRoleNames(h) {
		if role == "ctrlz_migrator" {
			continue // goose's session locker, as in the probes above
		}
		c, err := h.db.Conn(h.ctx, role)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		var out string
		if err := c.QueryRow(h.ctx, `SELECT pg_catalog.ts_rewrite('a & b'::tsquery, 'b'::tsquery, 'c'::tsquery)::text`).Scan(&out); err != nil {
			t.Errorf("%s: the three-argument ts_rewrite, which runs no string, was closed too: %v", role, err)
		}
		c.Close(context.Background())
	}

	if v := runCheck(t, h, catalogtest.CheckCatalogReach, h.fx); len(v) != 0 {
		t.Fatalf("the migrated database is not clean for check 30: %v", v)
	}
	for _, m := range []struct {
		name, want string
		sql        []string
	}{
		{"PUBLIC holds query_to_xml again", "PUBLIC holds EXECUTE on pg_catalog function query_to_xml(query text, nulls boolean, tableforest boolean, targetns text)",
			[]string{`GRANT EXECUTE ON FUNCTION pg_catalog.query_to_xml(text, boolean, boolean, text) TO PUBLIC`}},
		{"PUBLIC holds ts_stat again", "PUBLIC holds EXECUTE on pg_catalog function ts_stat(query text, OUT word text",
			[]string{`GRANT EXECUTE ON FUNCTION pg_catalog.ts_stat(text) TO PUBLIC`}},
		{"PUBLIC holds currtid2 again", "PUBLIC holds EXECUTE on pg_catalog function currtid2(",
			[]string{`GRANT EXECUTE ON FUNCTION pg_catalog.currtid2(text, tid) TO PUBLIC`}},
		{"PUBLIC holds ts_rewrite(tsquery, text) again", "PUBLIC holds EXECUTE on pg_catalog function ts_rewrite(tsquery, text)",
			[]string{`GRANT EXECUTE ON FUNCTION pg_catalog.ts_rewrite(tsquery, text) TO PUBLIC`}},
		{"the tenant role holds table_to_xml", "ctrlz_tenant holds EXECUTE on pg_catalog function table_to_xml(",
			[]string{`GRANT EXECUTE ON FUNCTION pg_catalog.table_to_xml(regclass, boolean, boolean, text) TO ctrlz_tenant`}},
	} {
		t.Run(m.name, func(t *testing.T) {
			v := strings.Join(runCheck(t, h, catalogtest.CheckCatalogReach, h.fx, m.sql...), "\n")
			if !strings.Contains(v, m.want) {
				t.Errorf("check 30 did not report %q; it said %q", m.want, v)
			}
		})
	}
}
