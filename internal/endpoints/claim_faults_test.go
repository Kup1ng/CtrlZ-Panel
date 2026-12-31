package endpoints_test

import (
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
)

// failPresses makes the first inserts of a claim raise a SQLSTATE and counts every try in a sequence, which a rollback does not undo. It is
// SECURITY DEFINER because the role that inserts has no right on the sequence. The two verbs are the number of tries that fail and the code.
const failPresses = `
CREATE SEQUENCE public.p3_press_tries;
CREATE FUNCTION public.p3_fail_press() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF pg_catalog.nextval('public.p3_press_tries') <= %d THEN
    RAISE EXCEPTION 'forced by the test' USING ERRCODE = '%s';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER p3_fail_press BEFORE INSERT ON ctrlz.ip_claims FOR EACH ROW EXECUTE FUNCTION public.p3_fail_press()`

// P3 4.6 item 7 and 7.5 step 8 against a database, where the SQLSTATE is the server's and the store names it: a press that meets a 40P01
// or a 23P01 is tried once more, and a second loss is answered ip_unavailable. B holds the address that A presses, so a try has released
// B's claim by the time it fails: a lost press must leave B's claim as it was, with no mark and no notice. Mutations: the second try of
// public() removed (40P01 once is answered ip_unavailable), the second run of pressRetried removed (23P01 once), the ip_unavailable answer of
// pressRetried removed (the two lost cases are server errors).
func TestPressTriesAForcedDeadlockOrExclusionViolationOnceMore(t *testing.T) {
	const lostAlways = 100
	for _, tc := range []struct {
		name, code string
		losses     int // how many tries fail before one passes
	}{
		{"40P01 once", "40P01", 1},
		{"40P01 every time", "40P01", lostAlways},
		{"23P01 once", "23P01", 1},
		{"23P01 every time", "23P01", lostAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			f.withLinks(t)
			a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
			b, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
			f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
			const addr = "198.51.100.9"
			if out, err := f.press(t, bLink, addr); err != nil || out.Outcome != "linked" {
				t.Fatalf("B's press: %v %+v", err, out)
			}
			f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
			f.exec(t, fmt.Sprintf(failPresses, tc.losses, tc.code))
			notices := f.count(t, `SELECT count(*) FROM ctrlz.notifications`)

			out, err := f.press(t, aLink, addr)
			if tries := f.count(t, `SELECT last_value::int FROM public.p3_press_tries`); tries != 2 {
				t.Errorf("%d tries, want 2", tries)
			}
			aState, _ := f.claimState(t, a.ID, addr+"/32")
			bState, displaced := f.claimState(t, b.ID, addr+"/32")
			if tc.losses == 1 {
				if err != nil || out.Outcome != "linked" {
					t.Fatalf("a press that lost once: %v %+v", err, out)
				}
				if aState != "active" || bState != "released" || !displaced {
					t.Errorf("after the press: A %q, B %q displaced %v", aState, bState, displaced)
				}
				if f.outbox(t, f.A.Tenant) != 1 || f.outbox(t, f.B.Tenant) != 1 {
					t.Errorf("marks: A %d, B %d; want one each", f.outbox(t, f.A.Tenant), f.outbox(t, f.B.Tenant))
				}
				return
			}
			if kind := refusal(t, err).Kind; kind != endpoints.KindIPUnavailable {
				t.Errorf("a press that lost twice: kind %v, want ip_unavailable", kind)
			}
			if aState != "" || bState != "active" || displaced {
				t.Errorf("a lost press wrote: A %q, B %q displaced %v", aState, bState, displaced)
			}
			if n := f.outbox(t, f.A.Tenant) + f.outbox(t, f.B.Tenant); n != 0 {
				t.Errorf("a lost press marked %d times", n)
			}
			if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications`) - notices; n != 0 {
				t.Errorf("a lost press wrote %d notices", n)
			}
		})
	}
}
