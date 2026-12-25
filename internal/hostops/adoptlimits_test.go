package hostops

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Nobody is awake while the run goes on (6.5): the limits of its steps fit inside the units that run them and inside the deadline,
// so that a hung call ends a step and not the night. Mutations: a step limit raised past the sum, a unit whose TimeoutStartSec no
// longer matches the number the sums use, `status --wait` giving up inside the longest closed time.
func TestAdoptLimitsFitTheUnits(t *testing.T) {
	steps := []time.Duration{adoptStep1Limit, adoptStep2Limit, adoptStep3Limit, adoptStep4Limit, adoptStep5Limit, adoptStep6Limit,
		adoptStep7Limit, adoptStep8Max, adoptStep9Limit, adoptStep10Limit, adoptStep11Limit}
	var all time.Duration
	for _, d := range steps {
		all += d
	}
	// The job: the wait for the host lock, every step and the finish; or, when step 10 fails, the two late writes instead.
	if job := AdoptHostLockWait + all + max(adoptFinishLimit, 2*adoptLateWrite); job >= adoptJobTimeout {
		t.Errorf("the job may need %s of its %s", job, adoptJobTimeout)
	}
	// The deadline is armed in step 2: what follows it up to the commit must end before it fires.
	if window := all - adoptStep1Limit; window > AdoptWindowLimit {
		t.Errorf("steps 2 to 11 may take %s, the deadline fires after %s", window, AdoptWindowLimit)
	}
	if AdoptHostLockWait+adoptFinishLimit >= adoptBackTimeout {
		t.Error("a finish by the back unit does not fit in its time")
	}
	// A try of the way back (10): the kill, the lock, the scratch and every step. Systemd must never cut a try that no step cut.
	back := AdoptBackStopLimit + AdoptHostLockWait + adoptBackScratch + adoptBackStep2Limit + adoptBackStep3Limit +
		adoptBackStep4Limit + adoptBackStep5Limit + adoptBackStep6Limit + adoptBackStep7Limit + adoptBackStep8Limit + adoptBackStep9Limit
	if back >= adoptBackTimeout {
		t.Errorf("a try of the way back may need %s of its %s", back, adoptBackTimeout)
	}
	// Within step 7 the stores, then the views, leave time for the start of the whole stack.
	if adoptBackDataLimit+adoptBackViewsLimit >= adoptBackStep7Limit {
		t.Errorf("the stores and the views take %s of step 7's %s", adoptBackDataLimit+adoptBackViewsLimit, adoptBackStep7Limit)
	}
	// The health of the old panel gives up by itself, and says what was red, before its step is cut.
	if adoptBackHealthWithin >= adoptBackStep8Limit {
		t.Errorf("step 8 waits %s within a limit of %s", adoptBackHealthWithin, adoptBackStep8Limit)
	}
	if adoptStatusWaitMax <= AdoptClosedMax {
		t.Errorf("status --wait gives up after %s, the panel may be closed for %s", adoptStatusWaitMax, AdoptClosedMax)
	}
	sec := func(d time.Duration) string { return "TimeoutStartSec=" + strconv.Itoa(int(d/time.Second)) + "\n" }
	paths := DefaultAdoptPaths()
	if job := RenderAdoptJob(paths.Tool()); !strings.Contains(job, sec(adoptJobTimeout)) {
		t.Errorf("the job unit does not end at %s:\n%s", adoptJobTimeout, job)
	}
	if back := RenderAdoptBack(paths.Tool()); !strings.Contains(back, sec(adoptBackTimeout)) {
		t.Errorf("the back unit does not end at %s:\n%s", adoptBackTimeout, back)
	}
	for rehearsed, want := range map[int]time.Duration{0: adoptStep8Min, 25: adoptStep8Min, 60: 70 * time.Second, 120: adoptStep8Max,
		900: adoptStep8Max} {
		if got := adoptStep8Limit(rehearsed); got != want {
			t.Errorf("step 8 of a rehearsal of %d s: %s, want %s", rehearsed, got, want)
		}
	}
}

// What the checks of the window read from programs, each answer taken or refused. Mutations: a set read without its elements, an
// audit head or a pin of another shape taken, `keys status` with one value that does not open read as all open.
func TestAdoptWindowReadsWhatProgramsSay(t *testing.T) {
	listing := "table inet ctrlz_gate {\n\tset seen9443_4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 198.51.100.101 expires 4s,\n" +
		"\t\t\t     198.51.100.103 }\n\t}\n}\n"
	want := []netip.Addr{netip.MustParseAddr("198.51.100.101"), netip.MustParseAddr("198.51.100.103")}
	if got := adoptSetElements(listing); !slices.Equal(got, want) {
		t.Errorf("elements: %v", got)
	}
	if got := adoptSetElements("table inet ctrlz_gate {\n\tset seen9443_6 {\n\t\ttype ipv6_addr\n\t}\n}\n"); len(got) != 0 {
		t.Errorf("an empty set: %v", got)
	}

	for out, open := range map[string]bool{
		"domain admin_totp: 1\n  admin_users.totp_secret_ct: key 1: 2 (all open)\n": true,
		"  admin_users.totp_secret_ct: key 1: 1 (all open), key 2: 3 (all open)\n":  true,
		"  admin_users.totp_secret_ct: no rows\n":                                   true,
		"  admin_users.totp_secret_ct: key 1: 2 (1 open, 1 not readable)\n":         false,
		"  admin_users.totp_secret_ct: key 1: 1 (all open), key 2: 3 (none open)\n": false,
		"domain admin_totp: 1\n": false,
		"":                       false,
	} {
		if got := adoptKeysOpen(out); got != open {
			t.Errorf("keys status %q: %v", out, got)
		}
	}

	hash := strings.Repeat("0f", 32)
	if got, err := adoptAuditHead("42|" + hash + "\n"); err != nil || got != `{"kind":"head","audit_id":42,"audit_hash":"`+hash+`"}` {
		t.Errorf("head: %q, %v", got, err)
	}
	if got, err := adoptAuditHead("\n"); err != nil || got != `{"kind":"head","audit_id":0,"audit_hash":""}` {
		t.Errorf("the head of an empty log: %q, %v", got, err)
	}
	for _, bad := range []string{"42", "0|" + hash, "x|" + hash, "42|" + hash[:62], "42|" + strings.ToUpper(hash), "42|" + hash + "|1"} {
		if _, err := adoptAuditHead(bad); err == nil {
			t.Errorf("head %q was taken", bad)
		}
	}

	if got, err := adoptPinHex("Dw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8PDw8=\n"); err != nil || got != strings.Repeat("0f", 32) {
		t.Errorf("pin: %q, %v", got, err)
	}
	for _, bad := range []string{"", "Dw8P", "not base64"} {
		if _, err := adoptPinHex(bad); err == nil {
			t.Errorf("pin %q was taken", bad)
		}
	}

	env := "CTRLZ_HUB_HOST=old.example\n# CTRLZ_PANEL_HOST=commented.example\nCTRLZ_PANEL_HOST=\"panel.example\"\nCTRLZ_HUB_HOST=hub.example\n"
	if got := adoptEnvValue(env, "CTRLZ_HUB_HOST"); got != "hub.example" {
		t.Errorf("the last line of a key: %q", got)
	}
	if got := adoptEnvValue(env, "CTRLZ_PANEL_HOST"); got != "panel.example" {
		t.Errorf("a quoted value: %q", got)
	}
	if got := adoptWebHosts(env + "CLAIM_HOST=panel.example\n"); !slices.Equal(got, []string{"panel.example"}) {
		t.Errorf("web hosts: %v", got)
	}
}

// The window writes the release's units while the run is not committed: a timer enabled then would start at a boot in the middle of
// it. The firewall's timer is not held, since the run starts it and the commit needs it. Mutations: HoldTimers ignored, or holding
// the firewall's timer too.
func TestApplyHostHoldsTheReleasesTimers(t *testing.T) {
	run := &recRun{}
	hp := scratchHostPaths(t)
	if err := ApplyHost(context.Background(), ApplyHostInput{HostDir: releaseHost(t, "tool"), Paths: hp, Run: wrapRun{run}, Panel: true,
		HoldTimers: true}); err != nil {
		t.Fatal(err)
	}
	held := 0
	for _, c := range run.calls {
		if strings.HasPrefix(c, "systemctl enable ") && strings.HasSuffix(c, ".timer") {
			if c != "systemctl enable ctrlz-firewall.timer" {
				t.Errorf("a held apply enabled a timer: %s", c)
			}
			held++
		}
		if strings.HasPrefix(c, "systemctl enable --now ") && strings.HasSuffix(c, ".timer") {
			t.Errorf("a held apply started a timer: %s", c)
		}
	}
	if held != 1 {
		t.Errorf("the firewall's timer was not enabled: %v", run.calls)
	}
}
