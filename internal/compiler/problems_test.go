package compiler

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/blob"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// globs adds n switched-on wildcard rules on one suffix to a profile.
func globs(in *TenantInput, pid uuid.UUID, n int) {
	for i := 0; i < n; i++ {
		in.Rules = append(in.Rules, store.ProfileRule{ProfileID: pid, RuleRow: store.RuleRow{
			ID: uuid.UUID{0: 0xE1, 14: pid[15], 15: byte(i)}, Key: fmt.Sprintf("p%d*.example.org", i), MatchKind: "glob", Action: "block", Enabled: true}})
	}
}

// Mutants: a problem never written; written for the wrong tenant; the alert keyed by tenant and reason, which hides the second
// profile; the suffix or a rule in the alert; the other tenant's change held back.
func TestAFrozenProfileIsStoredAndNamedInItsOwnAlert(t *testing.T) {
	e := newEnv(t, nil)
	a, b := uid(1, 1), uid(1, 2)
	ia, ib := newTenantInput(), newTenantInput()
	ia.profile(uid(2, 1), "a.example")
	ia.profile(uid(2, 2), "b.example")
	ia.endpoint(uid(3, 1), uid(2, 1))
	ia.endpoint(uid(3, 3), uid(2, 2))
	ib.profile(uid(2, 9), "a.example")
	ib.endpoint(uid(3, 2), uid(2, 9))
	globs(ia, uid(2, 1), 65)
	globs(ib, uid(2, 9), 64)
	e.m.tenants[a], e.m.tenants[b] = ia, ib
	e.m.mark(a, uuid.New())
	e.m.mark(b, uuid.New())
	e.settle()

	p, ok := e.m.problem(a, uid(2, 1))
	if !ok || p.Reason != string(ProfileWildcardSuffix) || p.Suffix != "example.org" {
		t.Fatalf("problem %+v (stored %v)", p, ok)
	}
	if _, ok := e.m.problem(a, uid(2, 2)); ok || len(e.m.problems[b]) != 0 {
		t.Fatal("a profile that compiles has a problem")
	}
	if len(e.node().Endpoints) != 2 {
		t.Fatalf("%d Endpoints on the node: the profiles that compile must reach it", len(e.node().Endpoints))
	}

	globs(ia, uid(2, 2), 65)
	e.m.mark(a, uuid.New())
	e.settle()
	named := map[uuid.UUID]int{}
	for _, al := range e.m.alerts {
		if al.Reason != ReasonProfile {
			continue
		}
		if al.Tenant != a || al.Cause != ProfileWildcardSuffix {
			t.Fatalf("alert %+v", al)
		}
		named[al.Profile]++
		var params map[string]string
		if err := json.Unmarshal(al.params().JSON(), &params); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"reason": "profile_failed", "tenant_id": a.String(), "profile_id": al.Profile.String(), "cause": "wildcard_suffix"}
		if fmt.Sprint(params) != fmt.Sprint(want) {
			t.Fatalf("alert params %v, want %v", params, want)
		}
		if !strings.Contains(al.key().String(), al.Profile.String()) {
			t.Fatalf("alert key %q does not tell profiles apart", al.key().String())
		}
	}
	if len(named) != 2 || named[uid(2, 1)] == 0 || named[uid(2, 2)] == 0 {
		t.Fatalf("alerts by profile %v", named)
	}
}

// Mutants: the row dropped before the entry is committed (the page would say the change reached the nodes when it did not);
// the row kept after it did.
func TestAProblemGoesOnlyOnceTheEntryIsWritten(t *testing.T) {
	e := newEnv(t, nil)
	a := uid(1, 1)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	globs(in, uid(2, 1), 65)
	e.m.tenants[a] = in
	e.m.mark(a, uuid.New())
	e.settle()
	if _, ok := e.m.problem(a, uid(2, 1)); !ok {
		t.Fatal("not stored")
	}

	in.Rules = in.Rules[:len(in.Rules)-1] // 64: it compiles now
	e.m.mark(a, uuid.New())
	e.m.failCommit = errBoom
	var failed error
	for i := 0; i < 30 && failed == nil; i++ {
		e.clk.add(500 * time.Millisecond)
		failed = e.c.Tick(e.ctx)
	}
	if failed == nil {
		t.Fatal("the failed commit was not reported")
	}
	if _, ok := e.m.problem(a, uid(2, 1)); !ok {
		t.Fatal("the problem went before the change reached the log")
	}
	e.clk.add(time.Minute)
	e.settle()
	if _, ok := e.m.problem(a, uid(2, 1)); ok || e.m.seqs() == 0 {
		t.Fatalf("the problem stayed after the profile compiled (%d entries)", e.m.seqs())
	}
}

// Mutant: every pass writes every problem, so a tenant that stays broken costs a write at each retry.
func TestARetryThatFindsTheSameWritesNoProblem(t *testing.T) {
	e := newEnv(t, nil)
	a := uid(1, 1)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	globs(in, uid(2, 1), 65)
	e.m.tenants[a] = in
	e.m.mark(a, uuid.New())
	e.settle()
	writes, reads := e.m.problemWrites, e.m.reads
	for i := 0; i < 3; i++ {
		e.clk.add(2 * time.Minute)
		e.settle()
	}
	if e.m.reads == reads {
		t.Fatal("the tenant was not compiled again, so the test says nothing")
	}
	if e.m.problemWrites != writes {
		t.Fatalf("%d more writes of a problem that did not change", e.m.problemWrites-writes)
	}
}

// Mutant: the error of the write ignored: the tenant compiled, left the retry set, and its page would say "not applied" until
// some later full pass.
func TestAProblemThatCouldNotBeWrittenKeepsTheTenantForARetry(t *testing.T) {
	e := newEnv(t, nil)
	a := uid(1, 1)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	globs(in, uid(2, 1), 65)
	e.m.tenants[a] = in
	e.m.mark(a, uuid.New())
	e.settle()

	in.Rules = in.Rules[:len(in.Rules)-1]
	e.m.problemsErr = errBoom
	e.m.mark(a, uuid.New())
	e.clk.add(time.Minute)
	e.tick(0)
	e.tick(11 * time.Second)
	if !e.c.retry[a] {
		t.Fatal("a tenant whose problem row could not be dropped left the retry set")
	}
	e.m.problemsErr = nil
	e.clk.add(2 * time.Minute)
	e.settle()
	if _, ok := e.m.problem(a, uid(2, 1)); ok || len(e.c.retry) != 0 {
		t.Fatalf("the row stayed or the tenant is still retried (%d)", len(e.c.retry))
	}
}

// Mutant: the writes of one flush made with no renewal between them: a compiler that waited on one tenant's row and lost the
// lease goes on writing, over what the new holder has found since.
func TestALostLeaseStopsTheNextProblemWrite(t *testing.T) {
	e := newEnv(t, nil)
	for i := byte(1); i <= 2; i++ {
		in := newTenantInput()
		in.profile(uid(2, i), "a.example")
		in.endpoint(uid(3, i), uid(2, i))
		globs(in, uid(2, i), 65)
		e.m.tenants[uid(1, i)] = in
		e.m.mark(uid(1, i), uuid.New())
	}
	e.m.onProblems = func() {
		// The write took longer than the lease, and another process holds it now. The mock's lock is held here.
		e.clk.add(time.Minute)
		e.m.holder, e.m.leaseUntil = "w2", e.clk.Now().Add(time.Hour)
	}
	var failed error
	for i := 0; i < 30 && failed == nil; i++ {
		e.clk.add(500 * time.Millisecond)
		failed = e.c.Tick(e.ctx)
	}
	if !errors.Is(failed, ErrLeaseLost) || e.m.problemWrites != 1 {
		t.Fatalf("%d writes of problems, error %v, want one write and the lost lease", e.m.problemWrites, failed)
	}
}

// Mutant: a compile that built no profile (over the blob budget, or the store refused a file) read as "every profile compiles",
// which clears the notice of a profile that is still frozen.
func TestADegradedCompileSaysNothingAboutWhichProfilesCompile(t *testing.T) {
	fa := &failingArtifacts{}
	e := newEnv(t, func(c *Config) { fa.Artifacts = c.Artifacts; c.Artifacts = fa })
	a := uid(1, 1)
	in := newTenantInput()
	in.profile(uid(2, 1), "a.example")
	in.profile(uid(2, 2), "b.example")
	in.endpoint(uid(3, 1), uid(2, 1))
	in.endpoint(uid(3, 2), uid(2, 2))
	globs(in, uid(2, 1), 65)
	e.m.tenants[a] = in
	e.m.mark(a, uuid.New())
	e.settle()

	// A new rule of the working profile makes a new file, which the store refuses, so the tenant is compiled with no blob.
	in.Rules = append(in.Rules, store.ProfileRule{ProfileID: uid(2, 2), RuleRow: store.RuleRow{ID: uuid.UUID{0: 0xE2}, Key: "new.example", MatchKind: "domain", Action: "block", Enabled: true}})
	fa.fail = true
	e.m.mark(a, uuid.New())
	e.clk.add(time.Minute)
	e.settle()
	if !e.alertFor(ReasonArtifacts, a) {
		t.Fatal("the compile was not degraded, so the test says nothing")
	}
	if _, ok := e.m.problem(a, uid(2, 1)); !ok {
		t.Fatal("a degraded compile dropped the problem of a frozen profile")
	}
}

// Mutants: a filter row with no mode refused once its filter has two modes, which freezes every profile that switched it on when
// it had one; the choice depending on map order.
func TestAFilterRowWithNoModeTakesTheFirstMode(t *testing.T) {
	for i := 0; i < 50; i++ {
		if w, ok := filterMode(map[string]uint16{"strict": 7, "relaxed": 3, "other": 9}, ""); !ok || w != 3 {
			t.Fatalf("mode %d %v, want 3", w, ok)
		}
	}
	if _, ok := filterMode(nil, ""); ok {
		t.Fatal("a filter with no mode at all compiled")
	}
	if _, ok := filterMode(map[string]uint16{"strict": 7}, "gone"); ok {
		t.Fatal("an unknown mode compiled")
	}
}

// The words of the limit say its number, in both languages, so a change of the blob limit cannot leave them behind.
//
// Mutant: blob.MaxBucket changes (or the words are edited) and the user is told a number the save path does not apply.
func TestTheWordsOfTheSuffixLimitNameItsNumber(t *testing.T) {
	persian := strings.NewReplacer("0", "۰", "1", "۱", "2", "۲", "3", "۳", "4", "۴", "5", "۵", "6", "۶", "7", "۷", "8", "۸", "9", "۹")
	number := fmt.Sprint(blob.MaxBucket)
	for lang, want := range map[string]string{"en": number, "fa": persian.Replace(number)} {
		data, err := os.ReadFile("../../packages/i18n/messages/" + lang + "/errors.json")
		if err != nil {
			t.Fatal(err)
		}
		var words struct {
			Limits struct{ Names map[string]string }
		}
		if err := json.Unmarshal(data, &words); err != nil {
			t.Fatal(err)
		}
		if got := words.Limits.Names["max_wildcards_per_suffix"]; !strings.Contains(got, want) {
			t.Errorf("%s: %q does not name %s", lang, got, want)
		}
	}
}
