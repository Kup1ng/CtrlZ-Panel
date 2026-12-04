package catalogtest

import (
	"reflect"
	"strings"
	"testing"
)

// The exemption of check 21's grant half is a (role, table) pair, not a role: ctrlz_auth owns most definer functions, and a role-wide
// exemption would let it hold DELETE on admin_users, or on a table added later, with no finding (review P5C-r1-1). The test is over the
// pure function, so it starts no container.
func TestInertDeletePairsNameTheTableAndNotOnlyTheRole(t *testing.T) {
	fx, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	pairs, findings := inertDeletePairs(fx)
	if len(findings) != 0 {
		t.Fatalf("the real fixtures: %v", findings)
	}
	if want := []string{"ctrlz_auth/tenants"}; !reflect.DeepEqual(pairs, want) {
		t.Errorf("the pairs of the real fixtures are %v, want %v: the purge of a deleting tenant is the one DELETE on an inert table", pairs, want)
	}

	// A function that says inert_delete but that no delete row names admits nothing; one with a row admits that table only.
	synth := &Fixtures{}
	synth.Functions.SecurityDefiner = []SDFunction{
		{Name: "purge_a", Owner: "auth", InertDelete: "why"},
		{Name: "purge_b", Owner: "scoped", InertDelete: "why"},
		{Name: "plain", Owner: "auth"},
	}
	synth.Guarded.Delete = map[string]map[string]string{
		"tenants":     {"fn:purge_a": "reason of the purge"},
		"admin_users": {},
	}
	pairs, findings = inertDeletePairs(synth)
	if len(findings) != 0 {
		t.Fatalf("synthetic fixtures: %v", findings)
	}
	if want := []string{"ctrlz_auth/tenants"}; !reflect.DeepEqual(pairs, want) {
		t.Errorf("pairs %v, want %v (purge_b has no delete row, plain has no inert_delete)", pairs, want)
	}

	// An owner the checks do not know is a finding, never a quiet default to ctrlz_scoped.
	synth.Functions.SecurityDefiner = []SDFunction{{Name: "purge_c", Owner: "", InertDelete: "why"}}
	pairs, findings = inertDeletePairs(synth)
	if len(pairs) != 0 || len(findings) != 1 || !strings.Contains(findings[0], "owner") {
		t.Errorf("an unknown owner: pairs %v, findings %v", pairs, findings)
	}
	// The slice is never nil, because a nil one reaches SQL as NULL and `<> ALL (NULL)` removes every row.
	if pairs == nil {
		t.Error("the pairs of a fixture with none are nil")
	}
}
