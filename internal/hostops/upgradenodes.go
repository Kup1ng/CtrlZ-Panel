package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The rolling upgrade of the nodes that `ctrlz upgrade` runs before it touches the panel (p7-admin-ops 10.9 item 4 steps 1 and 3, SC 8a.9):
// the panel serves the nodes' configuration, so a new node must run with the old panel, never the other way round. The host tool has no
// database connection; it reads `ctrlz-admin nodes` and raises a target with `ctrlz-admin node-target`, and every rule of a raise (one node at
// a time, 180 s apart, never below the installed version) is the database function's, so a bug here cannot restart two nodes together.

// NodeInfo is one object of `ctrlz-admin nodes` (internal/admincli nodeState). The field names are a contract.
type NodeInfo struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Slot           int     `json:"slot"`
	Status         string  `json:"status"`
	RunningVersion *uint64 `json:"running_version"`
	TargetVersion  *int64  `json:"target_version"`
	NodeUpgrade    *struct {
		Target uint64 `json:"target"`
		State  string `json:"state"`
		Error  string `json:"error"`
	} `json:"node_upgrade"`
	HeartbeatAgeS  *int64  `json:"heartbeat_age_s"`
	Isolated       bool    `json:"isolated"`
	AppliedSeq     int64   `json:"applied_seq"`
	Head           int64   `json:"head"`
	OpenQuarantine int     `json:"open_quarantine"`
	DNSWithdrawn   bool    `json:"dns_withdrawn"`
	GlobalRole     *string `json:"global_role"`
}

// HeartbeatFresh is the age, in seconds, under which a node counts as speaking (admincli.HeartbeatFreshS: twice the hub's write pace).
const HeartbeatFresh = 60

// NodeAdmin is what the rolling upgrade asks of the admin container.
type NodeAdmin interface {
	Nodes(ctx context.Context) ([]NodeInfo, error)
	// SetTarget asks for node to run version of the node bundle and returns the word of the answer (ok, too_soon, not_active, ...).
	SetTarget(ctx context.Context, node string, version uint64) (string, error)
	// ClearTarget takes a request back.
	ClearTarget(ctx context.Context, node string) error
}

// ComposeNodeAdmin is NodeAdmin over the verbs `admin nodes` and `admin node-target` of host-compose.sh.
type ComposeNodeAdmin struct{ Compose Composer }

// Nodes reads the listing.
func (c ComposeNodeAdmin) Nodes(ctx context.Context) ([]NodeInfo, error) {
	out, err := c.Compose.Do(ctx, "admin", "nodes")
	if err != nil {
		return nil, errors.New("ctrlz-admin nodes failed")
	}
	var ns []NodeInfo
	if err := json.Unmarshal(out, &ns); err != nil {
		return nil, errors.New("ctrlz-admin nodes did not answer in JSON")
	}
	return ns, nil
}

// SetTarget raises a target. A refusal of a rule ends the command with a code, and its word is on standard output all the same.
func (c ComposeNodeAdmin) SetTarget(ctx context.Context, node string, version uint64) (string, error) {
	out, err := c.Compose.Do(ctx, "admin", "node-target", node, strconv.FormatUint(version, 10))
	var res struct {
		Outcome string `json:"outcome"`
	}
	if jerr := json.Unmarshal(out, &res); jerr == nil && res.Outcome != "" {
		return res.Outcome, nil
	}
	if err != nil {
		return "", errors.New("ctrlz-admin node-target failed")
	}
	return "", errors.New("ctrlz-admin node-target did not answer in JSON")
}

// ClearTarget takes a target back.
func (c ComposeNodeAdmin) ClearTarget(ctx context.Context, node string) error {
	if _, err := c.Compose.Do(ctx, "admin", "node-target", node, "--clear"); err != nil {
		return errors.New("ctrlz-admin node-target --clear failed")
	}
	return nil
}

// NodeClock is the time the rolling upgrade reads and waits by.
type NodeClock struct {
	Now   func() time.Time
	Sleep func(time.Duration)
}

// The times of 10.9 item 4.
const (
	nodeReadEvery = 5 * time.Second // between two reads
	// nodeLag is how far behind, in time, a healthy node's applied_seq may be on the head of the config log. The listing reads the head
	// live but applied_seq as the node's last stored Heartbeat said it: the hub stores one at most every 30 s (hubtel.BeatEvery, looked
	// at every 5 s, of a Heartbeat sent every 5 s), so it is up to 40 s old, and a new entry also reaches a node up to 5 s later for
	// each node ahead of it in the rollout and has to be fetched and applied. Asking applied_seq to equal the head of the same read
	// therefore calls a healthy node behind for as long as the log keeps changing, which on a live panel is always (T-354). It stays
	// under nodeHold, so every entry that existed when a good window began has to be applied before that window can end.
	nodeLag = 75 * time.Second
	// catalogHold is the longest the rollout holds a catalog entry, and what is written after it, back from every node but its canary
	// (internal/compiler/rollout Config.Cap).
	catalogHold = 120 * time.Second
	// nodeWatch is how long the preflight and --skip-node watch a speaking node for the head of their first read. The entry at that head
	// may have been written that instant and then be held, and a released node still needs nodeLag to show it. A watch of nodeLag alone
	// refused a healthy fleet, and let --skip-node leave a healthy node behind, for a while after every catalog change.
	nodeWatch      = catalogHold + nodeLag
	preflightReads = int(nodeWatch/nodeReadEvery) + 1 // the reads of one watch span nodeWatch
	nodeHold       = 120 * time.Second                // the window in which every read must be good
	nodeStepMax    = 10 * time.Minute                 // from the raise to the end of the step
	nodeRetryEvery = 10 * time.Second                 // a raise that answered too_soon
)

// NodeStop is the end of a run at a node: the node and the closed word of the record (UpgradeErrors).
type NodeStop struct {
	Node string
	Word string
}

func (s *NodeStop) Error() string { return "the upgrade stopped at node " + s.Node + ": " + s.Word }

// active are the nodes the upgrade takes: status active, not skipped.
func activeNodes(all []NodeInfo, skip map[string]bool) []NodeInfo {
	var out []NodeInfo
	for _, n := range all {
		if n.Status == "active" && !skip[n.ID] {
			out = append(out, n)
		}
	}
	return out
}

// NodeOrder is the order of the rolling upgrade: the fallback of the global pair first, the other nodes by slot, the pair's primary last,
// so the half that serves the global names restarts while its partner answers, and the one that matters most goes when the rest are proven.
func NodeOrder(nodes []NodeInfo) []NodeInfo {
	rank := func(n NodeInfo) int {
		switch {
		case n.GlobalRole != nil && *n.GlobalRole == "fallback":
			return 0
		case n.GlobalRole != nil && *n.GlobalRole == "primary":
			return 2
		}
		return 1
	}
	out := append([]NodeInfo(nil), nodes...)
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i]), rank(out[j]); ri != rj {
			return ri < rj
		}
		return out[i].Slot < out[j].Slot
	})
	return out
}

// speaking says the node's heartbeat is fresh and it is not cut off.
func speaking(n NodeInfo) bool {
	return n.HeartbeatAgeS != nil && *n.HeartbeatAgeS < HeartbeatFresh && !n.Isolated
}

// reached says the node's applied_seq has come to want. A value above the head is one the log cannot give (a node ahead of a restored
// log, p7-admin-ops 9.8): it never counts as reached, and the operator leaves such a node out with --skip-node.
func reached(n NodeInfo, want int64) bool { return n.AppliedSeq >= want && n.AppliedSeq <= n.Head }

// watchCatchUp reads the listing every nodeReadEvery, preflightReads times at most, until done says the answer is known. It returns the
// last listing and, by node id, whether a node was seen to reach the head its first read showed. The goal is fixed when the watch begins:
// a head that moves with every change of a user would never be reached by a column that is written every 30 s.
func watchCatchUp(ctx context.Context, admin NodeAdmin, clk NodeClock, done func([]NodeInfo, map[string]bool) bool) ([]NodeInfo, map[string]bool, error) {
	goal := map[string]int64{}
	caught := map[string]bool{}
	for read := 1; ; read++ {
		all, err := admin.Nodes(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, n := range all {
			want, seen := goal[n.ID]
			if !seen {
				want, goal[n.ID] = n.Head, n.Head
			}
			if reached(n, want) {
				caught[n.ID] = true
			}
		}
		if read >= preflightReads || done(all, caught) {
			return all, caught, nil
		}
		clk.Sleep(nodeReadEvery)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
	}
}

// NodePreflight is the node part of the preflight (step 1): every node but the skipped ones speaks, is not isolated, and has applied, in
// one of the reads of watchCatchUp, the configuration log up to the head it had when the preflight began. The word is node_not_ready and
// the node is named.
func NodePreflight(ctx context.Context, admin NodeAdmin, skip map[string]bool, clk NodeClock) error {
	all, caught, err := watchCatchUp(ctx, admin, clk, func(all []NodeInfo, caught map[string]bool) bool {
		for _, n := range activeNodes(all, skip) {
			if !caught[n.ID] || !speaking(n) {
				return false
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	for _, n := range activeNodes(all, skip) {
		if !speaking(n) || !caught[n.ID] {
			return &NodeStop{Node: n.ID, Word: "node_not_ready"}
		}
	}
	return nil
}

// failed says the node reported the end of an attempt at version that is not a success.
func failed(n NodeInfo, version uint64) bool {
	if n.NodeUpgrade == nil || n.NodeUpgrade.Target != version {
		return false
	}
	switch n.NodeUpgrade.State {
	case "failed", "rolled_back", "refused":
		return true
	}
	return false
}

// nodesBelow says some node the run takes runs a version under version, or has not reported one: a raise is needed.
func nodesBelow(all []NodeInfo, skip map[string]bool, version uint64) bool {
	for _, n := range activeNodes(all, skip) {
		if n.RunningVersion == nil || *n.RunningVersion < version {
			return true
		}
	}
	return false
}

// markingAdmin writes the node high-water mark of versions.json before the first raise of a run. The mark is what `ctrlz rollback` judges
// the pair window against, and it was written only when the panel moved (step 4), so a --nodes-only run and a run that stopped at a node
// left nodes on the new bundle with the mark still at the release in use (C3-R4-5, C3-SEC-W22-2). It is written before the raise and not
// after the node took it: a mark above the truth only closes a rollback, a mark below it lets the panel go two releases under a node.
//
// The mark is also taken back. A first raise that the admin refuses with a word (or a run that ends on too_soon with no node asked), when no
// node of the run has answered ok, leaves the nodes where they were, and a mark that stayed would close every later rollback and sit above
// the bundle a node import may take, with nothing but a hand edit to lower it (C3-SEC-W22R2-2). The old mark is saved in upgrade.json
// before versions.json is written, so a kill between the two leaves nothing to undo, and a kill after leaves a rerun that can.
type markingAdmin struct {
	NodeAdmin
	trustDir string
	st       *UpgradeState
	save     func() error
	// version is the node version of the release: the value this run raises the mark to, and the one it puts back from.
	version uint64
	marked  bool
	// fresh says this process lifted the mark itself. A rerun after a kill that finds the mark lifted cannot tell whether the cut came before
	// or after the admin took a raise, so it never takes the mark back.
	fresh bool
}

// SetTarget raises the mark, once, and then asks for the raise; a mark that cannot be written ends the run before any node is touched.
func (m *markingAdmin) SetTarget(ctx context.Context, node string, version uint64) (string, error) {
	if !m.marked {
		if err := m.raise(); err != nil {
			return "", errors.New("versions.json could not be written")
		}
		m.marked = true
	}
	word, err := m.NodeAdmin.SetTarget(ctx, node, version)
	switch {
	case err != nil:
		// The answer is not known: the admin may have taken the request, so the mark stays (the safe side).
	case word == "ok":
		if !m.st.NodeAsked {
			m.st.NodeAsked = true
			_ = m.save()
		}
	case word != "too_soon":
		m.Undo()
	}
	return word, err
}

// raise lifts the mark to the release's node version and keeps the old value in upgrade.json first.
func (m *markingAdmin) raise() error {
	v, err := trust.ReadVersions(m.trustDir)
	if err != nil {
		return err
	}
	if m.version <= v.Node {
		return nil // nothing to lift, so nothing to put back
	}
	if !m.st.NodeMarked {
		m.st.NodeMarkFrom, m.st.NodeMarked = v.Node, true
		if err := m.save(); err != nil {
			return err
		}
		m.fresh = true
	}
	return trust.UpdateVersions(m.trustDir, func(x *trust.Versions) {
		if m.version > x.Node {
			x.Node = m.version
		}
	})
}

// Undo puts the old mark back when this run raised it and no node answered ok to a raise. It does nothing when the file holds another
// value than the one this run wrote (something else moved it), and a mark that cannot be written stays, which is the safe side.
func (m *markingAdmin) Undo() {
	if !m.fresh || !m.st.NodeMarked || m.st.NodeAsked {
		return
	}
	old := m.st.NodeMarkFrom
	if err := trust.UpdateVersions(m.trustDir, func(x *trust.Versions) {
		if x.Node == m.version {
			x.Node = old
		}
	}); err != nil {
		return
	}
	m.st.NodeMarked = false
	_ = m.save()
}

// NodePhase runs step 3 over the nodes. It returns nil when every node runs version, and a *NodeStop when one did not.
func NodePhase(ctx context.Context, admin NodeAdmin, version uint64, skip map[string]bool, clk NodeClock, say func(string, ...any)) error {
	all, err := admin.Nodes(ctx)
	if err != nil {
		return err
	}
	// A target left on a node that is skipped would restart it as soon as its turn of the hub's own rule came; the operator asked it be left.
	for _, n := range all {
		if skip[n.ID] && n.TargetVersion != nil {
			if err := admin.ClearTarget(ctx, n.ID); err != nil {
				return err
			}
		}
	}
	for _, n := range NodeOrder(activeNodes(all, skip)) {
		if err := upgradeOne(ctx, admin, n, version, clk, say); err != nil {
			return err
		}
	}
	return nil
}

func find(ns []NodeInfo, id string) (NodeInfo, bool) {
	for _, n := range ns {
		if n.ID == id {
			return n, true
		}
	}
	return NodeInfo{}, false
}

// freshNode reads the listing again and returns the node's row of now. A node that has gone from the listing ends the run at it.
func freshNode(ctx context.Context, admin NodeAdmin, n NodeInfo) (NodeInfo, error) {
	all, err := admin.Nodes(ctx)
	if err != nil {
		return NodeInfo{}, err
	}
	cur, ok := find(all, n.ID)
	if !ok {
		return NodeInfo{}, &NodeStop{Node: n.ID, Word: "node_failed"}
	}
	return cur, nil
}

// runsWithoutFailure is the test of "a node already running node_version with no failure reported is done" (10.9 item 4 step 3). A node
// whose serving check failed after the new build was in place (the unit's `FAILED soa` or `FAILED agent`) keeps that build and reports the
// failure, so it runs the version and its last word is still a failure: the panel must not move ahead of it because a rerun of the command
// found the version in place. The run stops at it (exit 6) and leaves the target as it is; the operator looks at the node, takes the target
// back (`ctrlz-admin node-target ID --clear`), the node reports idle on its next heartbeat, and the same command then finds it done.
//
// Only "failed" is that failure. A node at the version whose last report at that target is an old rolled_back or refused attempt (the
// version was put on the node later by another route) is not stopped for it: those two words are for a node that has not taken the
// version, and they matter only before a raise (releaseFailedTarget) (C3-W22R3-6).
func runsWithoutFailure(n NodeInfo, version uint64, say func(string, ...any)) error {
	if !failed(n, version) || n.NodeUpgrade.State != "failed" {
		return nil
	}
	say("  node %s runs %d and its last report of that version is %s; look at it, take its target back with `ctrlz-admin node-target %s --clear`, and run the same command again", n.Name, *n.RunningVersion, n.NodeUpgrade.State, n.ID)
	return &NodeStop{Node: n.ID, Word: "node_failed"}
}

func upgradeOne(ctx context.Context, admin NodeAdmin, n NodeInfo, version uint64, clk NodeClock, say func(string, ...any)) error {
	// A node at the version, or above it (a panel rollback leaves the nodes on the newer bundle by design), has nothing to take: the database
	// refuses a target below the installed version, so asking would only stop the run at a node that is fine (C3-SEC-9).
	if n.RunningVersion != nil && *n.RunningVersion >= version {
		if err := runsWithoutFailure(n, version, say); err != nil {
			return err
		}
		if *n.RunningVersion == version {
			say("  node %s runs %d already", n.Name, version)
		} else {
			say("  node %s runs %d, above %d: left as it is", n.Name, *n.RunningVersion, version)
		}
		return nil
	}
	// The count of open quarantines is the node's at the raise, so it is read now and not taken from the listing NodePhase read before the
	// first node: a node late in the order would be judged against a count minutes old, and a quarantine of its own making in between
	// would end a healthy upgrade in node_timeout (C3-R2-7). The same fresh read decides whether the node needs the raise at all.
	n, err := freshNode(ctx, admin, n)
	if err != nil {
		return err
	}
	if n.RunningVersion != nil && *n.RunningVersion >= version {
		if err := runsWithoutFailure(n, version, say); err != nil {
			return err
		}
		say("  node %s runs %d already", n.Name, *n.RunningVersion)
		return nil
	}
	baseline := n.OpenQuarantine
	// The report of an earlier attempt at this version (the run stopped at this node, it was fixed, the command runs again) is still the
	// node's last word. The agent does not look again at a result it answered badly until it has seen the target cleared (the node's
	// nodeupgrade.Step), and judging that old word as the answer to the new raise would stop the run at once. So the target is taken back,
	// the node is waited for until it reports no failure at this version, and only then raised (C3-R1-4).
	if failed(n, version) {
		if err := releaseFailedTarget(ctx, admin, n, version, clk, say); err != nil {
			return err
		}
	}
	// The raise. A node that was asked too soon after another is asked again; any other word ends the run. The time the node gets is
	// counted from the raise and not from the start of this function: the fresh read and the clear wait above (up to three minutes) are
	// not the node's time to restart and hold, and a slow clear must not end a healthy node in node_timeout (C3-R3-4). The too_soon
	// retries have a bound of their own, counted from the first ask.
	asked := clk.Now()
	for {
		word, err := admin.SetTarget(ctx, n.ID, version)
		if err != nil {
			return err
		}
		if word == "ok" {
			break
		}
		if word != "too_soon" {
			return &NodeStop{Node: n.ID, Word: "node_failed"}
		}
		if clk.Now().Sub(asked) >= nodeStepMax {
			return &NodeStop{Node: n.ID, Word: "too_soon"}
		}
		clk.Sleep(nodeRetryEvery)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	start := clk.Now()
	say("  node %s: asked to run %d", n.Name, version)
	var goodSince time.Time
	var heads headTrail
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		all, err := admin.Nodes(ctx)
		if err != nil {
			return err
		}
		cur, ok := find(all, n.ID)
		if !ok {
			return &NodeStop{Node: n.ID, Word: "node_failed"}
		}
		if failed(cur, version) {
			return &NodeStop{Node: n.ID, Word: "node_failed"}
		}
		// Every read is noted, the bad ones too, or the trail would have holes where the node was restarting.
		want := heads.due(clk.Now(), cur.Head)
		good := cur.RunningVersion != nil && *cur.RunningVersion == version && speaking(cur) && reached(cur, want) &&
			cur.OpenQuarantine <= baseline && !cur.DNSWithdrawn
		switch {
		case !good:
			goodSince = time.Time{}
		case goodSince.IsZero():
			goodSince = clk.Now()
		}
		if good && !clk.Now().Before(goodSince.Add(nodeHold)) {
			say("  node %s: runs %d", n.Name, version)
			return nil
		}
		if !clk.Now().Before(start.Add(nodeStepMax)) {
			return &NodeStop{Node: n.ID, Word: "node_timeout"}
		}
		clk.Sleep(nodeReadEvery)
	}
}

// headSeen is the head one read showed.
type headSeen struct {
	at   time.Time
	head int64
}

// headTrail holds the heads the reads of one wait have shown, so a node is judged against a head old enough to have reached it: a node
// that stops applying falls behind nodeLag later however much the log moves, and one that keeps up is not judged against an entry that is
// seconds old.
type headTrail []headSeen

// due notes the head of a read taken at now and returns what the node must have applied by then: the newest head seen at least nodeLag
// ago, and while none is that old, the head of the wait's first read.
func (t *headTrail) due(now time.Time, head int64) int64 {
	s := append(*t, headSeen{at: now, head: head})
	for len(s) > 1 && !s[1].at.After(now.Add(-nodeLag)) {
		s = s[1:]
	}
	*t = s
	return s[0].head
}

// DescribeNodeStop is the line printed when a run stops at a node.
func DescribeNodeStop(s *NodeStop) string {
	return fmt.Sprintf("stopped at node %s (%s): nothing changed on the panel and the target stays in place; fix the node and run the same command again", s.Node, s.Word)
}

// nodeClearWait is how long a node gets to report that it saw its target cleared: a few heartbeats of the hub's thirty seconds.
const nodeClearWait = 3 * time.Minute

// releaseFailedTarget clears the target of a node whose last report is a failure at version and waits until the node's report is no longer
// that failure (it reports idle once it has seen the target gone). A node that does not answer within nodeClearWait ends the run at it.
func releaseFailedTarget(ctx context.Context, admin NodeAdmin, n NodeInfo, version uint64, clk NodeClock, say func(string, ...any)) error {
	say("  node %s: its last attempt at %d failed (%s); the target is taken back first", n.Name, version, n.NodeUpgrade.State)
	if err := admin.ClearTarget(ctx, n.ID); err != nil {
		return err
	}
	deadline := clk.Now().Add(nodeClearWait)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		all, err := admin.Nodes(ctx)
		if err != nil {
			return err
		}
		cur, ok := find(all, n.ID)
		if !ok {
			return &NodeStop{Node: n.ID, Word: "node_failed"}
		}
		if !failed(cur, version) {
			return nil
		}
		if !clk.Now().Before(deadline) {
			return &NodeStop{Node: n.ID, Word: "node_timeout"}
		}
		clk.Sleep(nodeReadEvery)
	}
}

// SkipFinding is what the run prints about one node the operator left out.
type SkipFinding struct {
	Node NodeInfo
	// Behind says the node is more than one bundle below the release's node version (or reports none): the pair of releases that are
	// allowed to meet is N and N-1 (10.1), so it is upgraded by hand or revoked.
	Behind bool
}

// CheckSkips judges --skip-node (10.4 step 3): the ids must name nodes, and a node the preflight would accept is not one to leave out.
// The panel would move ahead of a node that still serves DNS, which is the case the order of the upgrade exists to prevent (SC 8a.9), so
// the operator takes it out of service first (isolate or revoke). One read cannot tell: the stored applied_seq of a healthy node trails a
// changing log by up to the write pace, so a node that is speaking is watched as the preflight watches it. A node that is down, cut off or
// not active is judged at the first read. nodeVersion is the release's, 0 when it has none.
func CheckSkips(ctx context.Context, admin NodeAdmin, skip []string, nodeVersion uint64, clk NodeClock) ([]SkipFinding, error) {
	serving := func(n NodeInfo) bool { return n.Status == "active" && speaking(n) }
	all, caught, err := watchCatchUp(ctx, admin, clk, func(all []NodeInfo, caught map[string]bool) bool {
		waiting := false
		for _, id := range skip {
			n, ok := find(all, id)
			if !ok || (serving(n) && caught[id]) {
				return true // the run is refused whatever the others do
			}
			waiting = waiting || serving(n)
		}
		return !waiting
	})
	if err != nil {
		return nil, err
	}
	var out []SkipFinding
	for _, id := range skip {
		n, ok := find(all, id)
		if !ok {
			return nil, &refusal{"unknown_node", "--skip-node names " + id + ", which is no node of this panel"}
		}
		if serving(n) && caught[id] {
			return nil, &refusal{"skip_healthy", "node " + n.Name + " is speaking and follows the configuration; leaving it behind would let the panel move ahead of a node that still answers DNS: isolate or revoke it first"}
		}
		behind := nodeVersion >= 2 && (n.RunningVersion == nil || *n.RunningVersion+1 < nodeVersion)
		out = append(out, SkipFinding{Node: n, Behind: behind})
	}
	return out, nil
}

// DescribeSkip is the line printed for a skipped node: its last reported version and how long ago it spoke.
func DescribeSkip(f SkipFinding) string {
	ver := "no version reported"
	if f.Node.RunningVersion != nil {
		ver = "running version " + strconv.FormatUint(*f.Node.RunningVersion, 10)
	}
	age := "never spoke"
	if f.Node.HeartbeatAgeS != nil {
		age = "last heartbeat " + strconv.FormatInt(*f.Node.HeartbeatAgeS, 10) + " s ago"
	}
	s := fmt.Sprintf("  skipped: node %s (%s), %s, %s", f.Node.Name, f.Node.ID, ver, age)
	if f.Behind {
		s += "; it is more than one bundle behind: upgrade it by hand or revoke it"
	}
	return s
}
