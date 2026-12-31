package hostops

import (
	"context"
	"fmt"
	"strings"
)

// The one look at the nodes of a run that is taken up past its node step (p7-admin-ops 10.12.10). The step saw every node well when it
// ended, which may be hours ago: a power cut, a try of the next day. The panel moves next, so the run says what the listing shows now.
// It says and decides nothing: a node that is down must not keep a half-done upgrade open, and `ctrlz rollback` stays open.
func (r *upgradeRun) lookAtNodes(ctx context.Context) {
	env := r.env
	admin := distrusting(env.Admin, r.st.NoWitness)
	all, err := admin.Nodes(ctx)
	// The unit may come before the admin container after a boot. The wait is said, or minutes without a line read as a hang.
	if err != nil && r.job {
		env.say("upgrade: waiting for the panel to answer before the nodes are read")
	}
	for until := env.Clock.Now().Add(upgradeNodeWait); err != nil && r.job && ctx.Err() == nil && env.Clock.Now().Before(until); {
		env.Clock.Sleep(nodeReadEvery)
		all, err = admin.Nodes(ctx)
	}
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		env.say("upgrade: the nodes could not be read before the panel moves; look at them with `ctrlz-admin nodes`")
		return
	}
	nodes := activeNodes(all, skipSet(r.st.Skip))
	well := true
	for _, n := range nodes {
		bad := nodeFindings(n, all, r.target.Info.NodeVersion)
		if len(bad) == 0 {
			continue
		}
		well = false
		env.say("upgrade: the nodes were read again before the panel moves: node %s (%s): %s. Look at it; the run goes on", n.Name, n.ID, strings.Join(bad, "; "))
	}
	if well {
		env.say("upgrade: the nodes were read again before the panel moves: %d taken by the run, and nothing is wrong with any of them", len(nodes))
	}
}

// nodeFindings is what a row shows to be wrong with a node whose step is over. Isolation under a cut of the outside is not (10.12.1).
func nodeFindings(n NodeInfo, all []NodeInfo, version uint64) []string {
	if !fresh(n) {
		return []string{silentWhy(n)}
	}
	var bad []string
	if other, alone := isolatedAlone(n, all); alone {
		bad = append(bad, aloneWhy(other))
	}
	if mute(n) {
		bad = append(bad, "its dns reports nothing")
	}
	switch {
	case n.DNSWithdrawn && n.DNSHold:
		bad = append(bad, "held out of DNS by the admin")
	case n.DNSWithdrawn:
		bad = append(bad, "withdrawn from DNS")
	}
	// A release without a node bundle has version 0, which every node is at.
	switch {
	case version == 0:
	case n.RunningVersion == nil:
		bad = append(bad, "reports no version")
	case *n.RunningVersion < version:
		bad = append(bad, fmt.Sprintf("runs version %d, below %d", *n.RunningVersion, version))
	case failed(n, version) && n.NodeUpgrade.State == "failed":
		bad = append(bad, fmt.Sprintf("its last report of version %d is failed", version))
	}
	return bad
}
