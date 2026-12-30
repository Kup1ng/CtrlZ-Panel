package updates_test

import (
	"strconv"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// p6-ops 6.2 as built item 2 and 11.4, the mirror path: a file the mirror brings is the scheduler's try of the class whose hint named it, so a
// signature that fails there counts against that class, unlike the same file in the inbox, which names no class. The file is of the hinted
// kind (node) and carries one bundle signature where the grant needs two, so it is refused for its signature and not for its kind
// (TestAMirrorHintOfOneKindCannotDeliverAnotherKind covers the kind).
//
// Mutations that fail it: a mirror file recorded as anonymous (no failure row, no alert); a failure counted twice, once by the inbox and once
// by the scheduler; an alert before the third failure or the 24-hour arm; a second alert for the same class.
func TestAMirrorFileWithAFailingSignatureCountsAgainstItsClass(t *testing.T) {
	k := newKit(t, nil)
	a := k.archive(signv1.Kind_KIND_NODE, 202612050000, map[string]string{"f": "x"}, 0)
	g := &fakeGetter{bodies: map[string][]byte{
		"https://mirror.test/index.json":                              []byte(`{"node":{"version":202612050000,"file":"n.ctrlz","size":` + strconv.Itoa(len(a)) + `}}`),
		"https://mirror.test/n.ctrlz":                                 a,
		"https://api.github.com/repos/XTLS/Xray-core/releases/latest": []byte(`{"tag_name":"v1.2"}`),
	}}
	k.build(func(c *updates.Config) { c.Release, c.MirrorBase = g, "https://mirror.test" })
	nodeAlerts := func() int {
		n := 0
		for _, al := range k.db.openAlerts(updates.AlertFailed) {
			if al.Key == "node" {
				n++
			}
		}
		return n
	}
	// Each step is past the backoff that the failure before it set (15 minutes, one hour, six hours), and under the 24-hour arm until the
	// third try, so the count of three is what raises the alert.
	for i, step := range []time.Duration{0, 20 * time.Minute, 2 * time.Hour, 7 * time.Hour} {
		k.clock.Add(step)
		k.tick()
		st := k.db.class("node")
		want := i + 1
		if st.Failures != want || st.LastError != "signature" {
			t.Fatalf("try %d: node row %+v, want %d failures with signature", want, st, want)
		}
		wantAlerts := 0
		if want >= 3 {
			wantAlerts = 1
		}
		if got := nodeAlerts(); got != wantAlerts {
			t.Fatalf("try %d: %d open update_failed alerts for node, want %d", want, got, wantAlerts)
		}
		if len(k.db.bundlesOf("node")) != 0 {
			t.Fatalf("try %d: a wrongly signed mirror file left a node row", want)
		}
		if names := k.inboxNames(); len(names) != 0 {
			t.Fatalf("try %d: the refused mirror file stays in the inbox: %v", want, names)
		}
	}
}
