package rehearse

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
)

// TestJudgeTenantCatchesAnotherTenantsChange (9.10 check 8, 13.1): the restore of one tenant must leave the others' checksums as they were. A changed row, a
// row of a tenant that was not there, and more rows back than were staged each fail. Mutation: a mutant erase without the tenant predicate changes the
// other tenant's checksum, which the first case is.
func TestJudgeTenantCatchesAnotherTenantsChange(t *testing.T) {
	mk := func(a, b sum) sums {
		return sums{"users": {"A": a, "B": b}, "tenants": {"A": {1, "x"}, "B": {1, "y"}}}
	}
	before := mk(sum{2, "a1"}, sum{3, "b1"})
	facts := map[string]int{}
	if err := judgeTenant(before, mk(sum{2, "a1"}, sum{3, "b1"}), "A", tenant.Counts{}, facts); err != nil || facts["others_changed"] != 0 {
		t.Fatalf("%v %v", facts, err)
	}
	if err := judgeTenant(before, mk(sum{2, "a1"}, sum{3, "b2"}), "A", tenant.Counts{}, map[string]int{}); err == nil || !strings.Contains(err.Error(), "other tenants") {
		t.Errorf("another tenant's changed row passed: %v", err)
	}
	if err := judgeTenant(before, mk(sum{1, "a2"}, sum{3, "b1"}), "A", tenant.Counts{}, map[string]int{}); err == nil {
		t.Error("a tenant with fewer rows than were staged passed")
	}
	if err := judgeTenant(before, mk(sum{1, "a2"}, sum{3, "b1"}), "A", tenant.Counts{Refused: 1}, map[string]int{}); err != nil {
		t.Errorf("a refused row is not an error: %v", err)
	}
	if err := judgeTenant(before, mk(sum{3, "a3"}, sum{3, "b1"}), "A", tenant.Counts{}, map[string]int{}); err == nil {
		t.Error("more rows back than were staged passed")
	}
}

// TestEraseSQLTakesTheOpenRowOfAnAccountThatIsBeingDeleted (ACCJ-S2-1): the drawn tenant may be inside its seven days, with its open
// erasure row, and a plain INSERT then breaks on account_erasures_open_uq. Catches: the second row written beside the open one; the open
// row left without purged_at; either statement without the tenant predicate. The database half is tenantdb's.
func TestEraseSQLTakesTheOpenRowOfAnAccountThatIsBeingDeleted(t *testing.T) {
	id := uuid.New()
	open := "tenant_id = '" + id.String() + "' AND undone_at IS NULL AND done_at IS NULL"
	got := eraseSQL(id, []string{"users"}, nil)
	for _, want := range []string{
		"UPDATE ctrlz.account_erasures SET purged_at = now() WHERE " + open + ";",
		"SELECT '" + id.String() + "', 'admin', false, now() WHERE NOT EXISTS (SELECT 1 FROM ctrlz.account_erasures WHERE " + open + ");",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the erasure lacks %q:\n%s", want, got)
		}
	}
}
