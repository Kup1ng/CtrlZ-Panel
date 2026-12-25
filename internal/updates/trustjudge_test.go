package updates_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// The daily judge of the root of trust (p6-ops 4.2 item 5) with a moved clock. The fake database says which alerts are open; that the real
// statements and worker_alert_close carry the same is TestTheWorkerRaisesAndClosesTheTrustAlerts of internal/app.

const oneDay = 24 * time.Hour

// writeRoot writes the kit's root.json again with these ends, as a rotation would leave new ones. A zero catalog time takes the catalog
// grant out of the root.
func writeRoot(k *kit, root, bundle, policy, catalog time.Time) {
	k.t.Helper()
	k.root.ExpiresAt = root.Unix()
	grants := k.root.Roles[:0:0]
	for _, g := range k.root.Roles {
		switch g.Role {
		case signv1.Role_ROLE_BUNDLE:
			g.ExpiresAt = bundle.Unix()
		case signv1.Role_ROLE_POLICY:
			g.ExpiresAt = policy.Unix()
		case signv1.Role_ROLE_CATALOG:
			if catalog.IsZero() {
				continue
			}
			g.ExpiresAt = catalog.Unix()
		}
		grants = append(grants, g)
	}
	k.root.Roles = grants
	raw, err := trust.EncodeRoot(k.root)
	if err != nil {
		k.t.Fatal(err)
	}
	k.write(filepath.Join(k.trust, "root.json"), raw)
}

// moveTo puts the kit's clock at t, forward or back.
func moveTo(k *kit, t time.Time) { k.clock.Add(t.Sub(k.clock.Now())) }

// openTrust is the open trust alerts as "kind key", sorted.
func openTrust(k *kit) []string {
	var out []string
	for _, kind := range []string{updates.AlertTrustExpiring, updates.AlertTrustCritical} {
		for _, a := range k.db.openAlerts(kind) {
			out = append(out, a.Kind+" "+a.Key)
		}
	}
	slices.Sort(out)
	return out
}

func wantOpen(t *testing.T, k *kit, step string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := openTrust(k); !slices.Equal(got, want) {
		t.Fatalf("%s (clock %s): open trust alerts %v, want %v", step, k.clock.Now().Format(time.RFC3339), got, want)
	}
}

// ackTrust closes every open alert, as an admin's acknowledgement does.
func ackTrust(k *kit) {
	k.db.mu.Lock()
	defer k.db.mu.Unlock()
	for i := range k.db.alerts {
		k.db.alerts[i].Open = false
	}
}

// The whole life of a root whose policy and catalog grants have one year and whose root and bundle grant have three (p6-ops 4.1).
//
// Mutations: another width than 90 or 30 days (the steps a second to each side of the boundary differ); an end that has passed read as
// further away than 30 days; trust_expiring left open beside trust_critical; a second row on a later judgement; one of the four subjects
// not judged; an alert that a rotation does not close; the severities swapped; params without the version or the end.
func TestTrustAlertsFollowTheMovedClock(t *testing.T) {
	k := newKit(t, nil)
	oneYear, threeYears := epoch.AddDate(1, 0, 0), epoch.AddDate(3, 0, 0)
	writeRoot(k, threeYears, threeYears, oneYear, oneYear)
	const (
		exp  = updates.AlertTrustExpiring + " "
		crit = updates.AlertTrustCritical + " "
	)
	for _, s := range []struct {
		name string
		at   time.Time
		want []string
	}{
		{"a new root", epoch, nil},
		{"a second before 90 days are left", oneYear.Add(-90*oneDay - time.Second), nil},
		{"90 days left", oneYear.Add(-90*oneDay - time.Second + oneDay), []string{exp + "policy", exp + "catalog"}},
		{"a second before 30 days are left", oneYear.Add(-30*oneDay - time.Second), []string{exp + "policy", exp + "catalog"}},
		{"30 days left", oneYear.Add(-30*oneDay - time.Second + oneDay), []string{crit + "policy", crit + "catalog"}},
		{"ended", oneYear.Add(40 * oneDay), []string{crit + "policy", crit + "catalog"}},
		{"the root and the bundle grant at 90 days", threeYears.Add(-90 * oneDay), []string{crit + "policy", crit + "catalog", exp + "root", exp + "bundle"}},
		{"all four near their end", threeYears.Add(-30 * oneDay), []string{crit + "root", crit + "bundle", crit + "policy", crit + "catalog"}},
		{"all four ended", threeYears.Add(5 * oneDay), []string{crit + "root", crit + "bundle", crit + "policy", crit + "catalog"}},
	} {
		moveTo(k, s.at)
		k.tick()
		wantOpen(t, k, s.name, s.want...)
	}

	// One row for a kind and a subject in the whole run, with the severity of 6.6 and the params of the raise.
	rows := map[string]int{}
	for _, a := range k.db.alerts {
		rows[a.Kind+" "+a.Key]++
		wantSeverity := map[string]string{updates.AlertTrustExpiring: "warning", updates.AlertTrustCritical: "critical"}[a.Kind]
		if a.Severity != wantSeverity {
			t.Errorf("%s %s has severity %q, want %q", a.Kind, a.Key, a.Severity, wantSeverity)
		}
		var p struct {
			Version   uint64 `json:"version"`
			ExpiresAt int64  `json:"expires_at"`
		}
		end := oneYear
		if a.Key == "root" || a.Key == "bundle" {
			end = threeYears
		}
		if err := json.Unmarshal(a.Params, &p); err != nil || p.Version != 1 || p.ExpiresAt != end.Unix() {
			t.Errorf("%s %s params %s (%v), want version 1 and the end %d", a.Kind, a.Key, a.Params, err, end.Unix())
		}
	}
	for name, n := range rows {
		if n != 1 {
			t.Errorf("%s was raised %d times", name, n)
		}
	}

	// The rotation of 4.2 starts every end again: the next judgement closes them all.
	now := k.clock.Now()
	k.root.Version = 2
	writeRoot(k, now.AddDate(3, 0, 0), now.AddDate(3, 0, 0), now.AddDate(1, 0, 0), now.AddDate(1, 0, 0))
	k.clock.Add(oneDay)
	k.tick()
	wantOpen(t, k, "after the rotation")
}

// A worker that starts over a root that has already ended says so at its first pass, and `root install` starts the worker anew, so a
// rotation is judged at once too. A grant with no end is one a verifier counts as ended.
//
// Mutations: the first pass waiting a day; an ended grant left unsaid; expires_at 0 read as "never".
func TestTrustAlreadyEndedAtTheFirstPass(t *testing.T) {
	k := newKit(t, nil)
	far := epoch.AddDate(2, 0, 0)
	writeRoot(k, far, time.Unix(0, 0), far, epoch.Add(-oneDay))
	k.tick()
	wantOpen(t, k, "first pass", updates.AlertTrustCritical+" bundle", updates.AlertTrustCritical+" catalog")

	writeRoot(k, far, far, far, far)
	k.build(nil)
	k.tick()
	wantOpen(t, k, "a restarted worker over the new root")
}

// 4.2 item 5 says daily. An acknowledged alert opens again a day later and no sooner, and a clock that was set back does not make the
// judge wait for the time it had written down.
//
// Mutations: a judgement every pass (an acknowledgement undone within seconds); one judgement only at the start; a due time compared
// without the guard against a clock set back.
func TestTrustIsJudgedDaily(t *testing.T) {
	k := newKit(t, nil)
	far := epoch.AddDate(2, 0, 0)
	writeRoot(k, far, far, far, epoch.Add(60*oneDay))
	k.tick()
	want := updates.AlertTrustExpiring + " catalog"
	wantOpen(t, k, "first pass", want)

	ackTrust(k)
	k.clock.Add(oneDay - time.Second)
	k.tick()
	wantOpen(t, k, "less than a day after the acknowledgement")
	k.clock.Add(time.Second)
	k.tick()
	wantOpen(t, k, "a day later", want)

	ackTrust(k)
	k.clock.Add(-time.Hour)
	k.tick()
	wantOpen(t, k, "the clock set back", want)
}

// A root without a catalog grant (the first root of P4) has no catalog end to speak of, and an alert left from before is closed.
//
// Mutations: a grant that is not in the root judged as ended; its open alert left alone.
func TestAGrantTheRootDoesNotHoldIsNotJudged(t *testing.T) {
	k := newKit(t, nil)
	far := epoch.AddDate(2, 0, 0)
	writeRoot(k, far, far, far, epoch.Add(60*oneDay))
	k.tick()
	wantOpen(t, k, "with the grant", updates.AlertTrustExpiring+" catalog")

	writeRoot(k, far, far, far, time.Time{})
	k.clock.Add(oneDay)
	k.tick()
	wantOpen(t, k, "without the grant")
}

// A root.json that cannot be read is an error of the pass, closes nothing, and is read again within an hour and not only the next day.
//
// Mutations: the error swallowed; alerts closed on a root nobody read; the next judgement a day away after a failed one.
func TestAnUnreadableRootClosesNothingAndIsReadAgain(t *testing.T) {
	k := newKit(t, nil)
	far := epoch.AddDate(2, 0, 0)
	writeRoot(k, far, far, far, epoch.Add(60*oneDay))
	k.tick()
	want := updates.AlertTrustExpiring + " catalog"
	wantOpen(t, k, "first pass", want)

	if err := os.Remove(filepath.Join(k.trust, "root.json")); err != nil {
		t.Fatal(err)
	}
	k.clock.Add(oneDay)
	if err := k.eng.Tick(context.Background()); err == nil {
		t.Fatal("a root that cannot be read is not reported")
	}
	wantOpen(t, k, "unreadable", want)

	writeRoot(k, far, far, far, far)
	k.clock.Add(time.Hour - time.Second)
	k.tick()
	wantOpen(t, k, "before the retry", want)
	k.clock.Add(time.Second)
	k.tick()
	wantOpen(t, k, "the retry")
}

// The wait for a bundles tree that is not mounted stops imports and fetches, not the judge: the root of trust is elsewhere and its end is
// as near.
//
// Mutation: the judge left out of the waiting pass.
func TestTrustIsJudgedWhileTheBundlesTreeIsMissing(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "node", Version: 1, State: "staged", SHA256: []byte("a")})
	far := epoch.AddDate(2, 0, 0)
	writeRoot(k, far, far, far, epoch.Add(oneDay))
	if err := k.eng.Tick(context.Background()); err == nil {
		t.Fatal("setup: the tree is not reported missing")
	}
	wantOpen(t, k, "waiting for the tree", updates.AlertTrustCritical+" catalog")
}

// Any failed start leaves the judge running, not only the wait for a tree: a bundles directory that is absent, or that the worker may
// not open, fails every pass, and the root of trust would run out in silence.
//
// Mutation: the judge run only for errTreeMissing.
func TestTrustIsJudgedWhenTheEngineCannotStart(t *testing.T) {
	k := newKit(t, nil)
	far := epoch.AddDate(2, 0, 0)
	writeRoot(k, far, far, far, epoch.Add(oneDay))
	if err := os.RemoveAll(k.bundles); err != nil {
		t.Fatal(err)
	}
	if err := k.eng.Tick(context.Background()); err == nil {
		t.Fatal("setup: a missing bundles directory does not fail the start")
	}
	wantOpen(t, k, "the start failed", updates.AlertTrustCritical+" catalog")
}

// A publish that a dead root or grant refuses names it on the class and in the answer to the operator's fetch. `import_failed` would send
// them to look for a fault in a zone that is good.
//
// Mutations: the cause dropped from Publish's error; the dnsroot importer answering import_failed for it; the two expiries swapped.
func TestADeadGrantNamesTheRootOfTrustOnTheClass(t *testing.T) {
	for _, c := range []struct {
		name          string
		root, catalog time.Duration
		want          updates.Code
		subject       string
	}{
		{"the catalog grant", 700 * oneDay, -oneDay, updates.CodeGrantExpired, "catalog"},
		{"the root", -oneDay, 700 * oneDay, updates.CodeRootExpired, "root"},
	} {
		t.Run(c.name, func(t *testing.T) {
			z := rootAt(t, 2026120400)
			k := rootKit(t, z, &fakeGetter{bodies: map[string][]byte{rootURL: z.text}}, nil)
			far := epoch.Add(700 * oneDay)
			writeRoot(k, epoch.Add(c.root), far, far, epoch.Add(c.catalog))
			id := k.request("fetch", "", "dnsroot", 0)
			k.tick()
			if got := k.result(id); got != string(c.want) {
				t.Errorf("the fetch was answered %q, want %s", got, c.want)
			}
			if st := k.db.class("dnsroot"); st.LastError != string(c.want) || st.Failures != 1 {
				t.Errorf("class row %+v, want one failure with %s", st, c.want)
			}
			if rows := k.db.bundlesOf("dnsroot"); len(rows) != 0 || !k.stagingEmpty() {
				t.Errorf("a refused publish left rows %+v or staged files", rows)
			}
			wantOpen(t, k, "the judge", updates.AlertTrustCritical+" "+c.subject)
		})
	}
}

// PublishCode reads the chain of Publish's error, so it names an end through any wrapping and nothing else by it.
//
// Mutation: a code by the text of the error, or ErrRootOfTrust alone read as an expiry (a catalog key the root does not name is not one).
func TestPublishCodeNamesOnlyAnEnd(t *testing.T) {
	for _, c := range []struct {
		err  error
		want updates.Code
	}{
		{fmt.Errorf("%w: %w", updates.ErrPublishRefused, updates.ErrRootOfTrust), updates.CodeImportFailed},
		{updates.ErrNoCatalogKey, updates.CodeImportFailed},
		{fmt.Errorf("%w: %w: %w", updates.ErrPublishRefused, updates.ErrRootOfTrust, manifest.ErrRoleExpired), updates.CodeGrantExpired},
		{fmt.Errorf("outer: %w", fmt.Errorf("%w: %w", updates.ErrPublishRefused, manifest.ErrRootExpired)), updates.CodeRootExpired},
	} {
		if got := updates.PublishCode(c.err); got != c.want {
			t.Errorf("PublishCode(%v) = %s, want %s", c.err, got, c.want)
		}
	}
}
