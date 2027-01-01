package api

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// T-403: a profile the compiler could not build says so to its tenant, in the list and on its own page, and to nobody else.
//
// Mutant: the read of the problems drops its tenant condition, or the profile view or the list leaves the problem out, or the
// member stays after the row is gone.
func TestNotAppliedIsTheOwnersAlone(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a, b := f.reauthed(A.Tenant, A.User), f.reauthed(B.Tenant, B.User)
	create := func(c *client, name string) uuid.UUID {
		f.ck.add(2e9)
		// The answer of createProfile is ProfileCreated: the profile is a member of it.
		var out struct{ Profile struct{ ID uuid.UUID } }
		c.do("POST", "/profiles", map[string]any{"name": name, "kind": "custom"}).want(201, "").json(&out)
		return out.Profile.ID
	}
	pa, pb := create(a, "Broken"), create(b, "Whole")
	read := func(c *client, path string) string {
		f.ck.add(2e9)
		return string(c.do("GET", path, nil).want(200, "").Body)
	}
	if got := read(a, "/profiles/"+pa.String()); strings.Contains(got, "not_applied") {
		t.Fatalf("a profile that compiles carries not_applied: %s", got)
	}
	// As the compiler writes it (internal/store ProfileProblemPut, held to the compiler by its own database test).
	f.env.Exec(t, `INSERT INTO ctrlz.profile_compile_problems (tenant_id, profile_id, reason, suffix) VALUES ($1, $2, 'wildcard_suffix', 'full.example')`,
		A.Tenant, pa)
	// The seed gives the second profile of every tenant a problem of its own and no compiler runs here to drop it. Without B's row
	// gone, B's list would carry the member for a profile that is B's, and the check below could not tell that from a leak.
	f.env.Exec(t, `DELETE FROM ctrlz.profile_compile_problems WHERE tenant_id = $1`, B.Tenant)
	for _, path := range []string{"/profiles/" + pa.String(), "/profiles"} {
		if got := read(a, path); !strings.Contains(got, `"not_applied"`) || !strings.Contains(got, `"wildcard_suffix"`) || !strings.Contains(got, "full.example") {
			t.Errorf("%s of the owner: %s", path, got)
		}
	}
	for _, path := range []string{"/profiles/" + pb.String(), "/profiles"} {
		if got := read(b, path); strings.Contains(got, "not_applied") || strings.Contains(got, "full.example") {
			t.Errorf("%s of another tenant shows the problem: %s", path, got)
		}
	}
	f.ck.add(2e9)
	b.do("GET", "/profiles/"+pa.String(), nil).want(404, "not_found")
	f.env.Exec(t, `DELETE FROM ctrlz.profile_compile_problems WHERE tenant_id = $1`, A.Tenant)
	if got := read(a, "/profiles/"+pa.String()); strings.Contains(got, "not_applied") {
		t.Errorf("not_applied stays after the problem is gone: %s", got)
	}
}
