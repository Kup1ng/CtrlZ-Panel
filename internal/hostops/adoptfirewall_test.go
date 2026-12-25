package hostops

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// While an adopt run is open the firewall run still loads the table, since Docker's drop-in runs it before Docker starts and a refusal
// would keep Docker down and the way back with it, but it recreates no service and leaves compose.env alone (6.4). Mutation: reading
// restore.json alone in the run recreates the worker in the middle of the conversion; refusing the whole run loads nothing.
func TestFirewallRunDuringAnAdoptRunLoadsAndRecreatesNothing(t *testing.T) {
	r := newRig(t)
	recreated := 0
	r.env.WorkerCreated = func(context.Context) (time.Time, bool, error) { return r.now.Add(-time.Hour), true, nil }
	r.env.Recreate = func(context.Context) error { recreated++; return nil }
	r.write(r.env.Paths.ComposeEnv, "CTRLZ_WORKER_DNS1=1.1.1.1\n")
	r.apply()
	before, err := os.ReadFile(r.env.Paths.ComposeEnv)
	if err != nil {
		t.Fatal(err)
	}
	r.write(r.env.Paths.HostFile, "uplink4 eth0 203.0.113.10/24 203.0.113.1\nresolver 10.0.0.60\n")
	adopt := hostlock.AdoptPath(r.env.Paths.RestorePath)
	r.write(adopt, `{"run":"r1","started_at":"`+adoptT0+`","result":""}`)
	r.now = r.now.Add(time.Minute)
	loads := r.run.count("nft -f " + r.env.Paths.FirewallFile)
	if code := r.apply(); code != FirewallOK {
		t.Fatalf("exit %d, logs %v", code, r.logs)
	}
	if got := r.run.count("nft -f " + r.env.Paths.FirewallFile); got != loads+1 {
		t.Fatalf("the changed table was loaded %d times", got-loads)
	}
	if recreated != 0 {
		t.Fatal("the worker was recreated while an adopt run is open")
	}
	if got, _ := os.ReadFile(r.env.Paths.ComposeEnv); string(got) != string(before) {
		t.Fatalf("compose.env was rewritten: %q", got)
	}
	// The run ends: the next firewall run does what was left.
	r.write(adopt, `{"run":"r1","result":"adopted","finished_at":"`+adoptT2+`"}`)
	r.now = r.now.Add(time.Minute)
	if code := r.apply(); code != FirewallOK || recreated != 1 {
		t.Fatalf("after the run: exit %d, recreated %d times", code, recreated)
	}
}
