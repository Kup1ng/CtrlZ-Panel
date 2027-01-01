package admincli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// `ctrlz-admin nodes` and `ctrlz-admin node-target` (p7-admin-ops 10.3). Like `trust` and `bundles`, they exist so that the host tool, which has
// no database connection, can run the rolling node upgrade of `ctrlz upgrade` through the admin container (`host-compose.sh admin ...`): it reads
// `nodes` to decide when a step has ended and raises the target of the next node with `node-target`. Neither prints a key, an address or a
// certificate: ids, names, versions, times and counts.

// HeartbeatFreshS is the age, in seconds, under which the host tool takes heartbeat_age_s as a node still speaking (p7-admin-ops 10.3). It is
// twice the hub's 30 s write pace, because the column is written at that pace and not on each Heartbeat (the node sends one every 5 s), so a
// healthy node can read 35 to 40 s just before its next write.
const HeartbeatFreshS = 60

// nodeState is one node as `nodes` prints it, one JSON object per node in a list. The field names are a contract with the host tool.
type nodeState struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Slot   int    `json:"slot"`
	Status string `json:"status"`
	// RunningVersion is the installed_version the node reported for its node bundle ("installed" of 10.3 is the running one); NodeVersion is the
	// text the Heartbeat carries. Either is empty or null for a node that reports none.
	RunningVersion *uint64 `json:"running_version"`
	NodeVersion    string  `json:"node_version"`
	TargetVersion  *int64  `json:"target_version"`
	// CatalogVersion is the catalogue the node says it serves (Heartbeat.catalog_version), null for a node that holds none: after a
	// catalogue is released this is how an operator sees which node took it. A node that refused it keeps the reason in its own journal.
	CatalogVersion *uint64 `json:"catalog_version"`
	// TargetSetAt is when the target was set or cleared: the two time rules of a raise count from it.
	TargetSetAt *time.Time `json:"target_set_at"`
	// NodeUpgrade is the report of the node's upgrade unit, null for a node that sends none.
	NodeUpgrade *nodeUpgradeState `json:"node_upgrade"`
	// HeartbeatAgeS is null for a node that never spoke. It is the age of nodes.last_heartbeat_at, which the hub writes at most every BeatEvery
	// (30 s) while the node speaks every 5 s: a healthy node reads between 0 and about 40 s, so a judge's freshness limit must be above that
	// (HeartbeatFreshS), and the same lag holds for AppliedSeq, which is written in the same statement.
	HeartbeatAgeS *int64 `json:"heartbeat_age_s"`
	Isolated      bool   `json:"isolated"`
	// Resolves says the last stored Heartbeat listed a resolve path that is healthy. `isolated` false alone does not say it: the node's agent
	// sends false with no path at all while its dns says nothing, or what dns said was refused (p7-admin-ops 10.12.1).
	Resolves       bool  `json:"resolves"`
	AppliedSeq     int64 `json:"applied_seq"`
	Head           int64 `json:"head"`
	OpenQuarantine int   `json:"open_quarantine"`
	DNSWithdrawn   bool  `json:"dns_withdrawn"`
	DNSHold        bool  `json:"dns_hold"`
	// GlobalRole is primary or fallback for a node of the global pair, null for any other (p7-admin-ops 10.9 item 4: the order of a rolling upgrade).
	GlobalRole *string `json:"global_role"`
}

type nodeUpgradeState struct {
	Target uint64 `json:"target"`
	State  string `json:"state"`
	Error  string `json:"error"`
}

// infoOf is the part of nodes.version_info that `nodes` reads. The hub writes it (internal/hub/hubtel versionInfo); a key that is missing, or of
// another type, reads as "not reported" and never as an error, because a node of an earlier build sends fewer keys.
type infoOf struct {
	NodeVersion    string `json:"node_version"`
	CatalogVersion uint64 `json:"catalog_version"`
	Isolated       bool   `json:"isolated"`
	Upstreams      []struct {
		Healthy bool `json:"healthy"`
	} `json:"upstreams"`
	Bundles []struct {
		Kind             string `json:"kind"`
		InstalledVersion uint64 `json:"installed_version"`
	} `json:"bundles"`
	NodeUpgrade *nodeUpgradeState `json:"node_upgrade"`
}

func nodeStateOf(r store.NodeUpgradeRow, now time.Time) nodeState {
	var info infoOf
	// A value that does not parse leaves info zero: the node then shows as not reporting, which is also the safe reading for the upgrade (a step
	// that waits for a version it cannot see does not end).
	if json.Unmarshal(r.VersionInfo, &info) != nil {
		info = infoOf{}
	}
	s := nodeState{
		ID: r.ID.String(), Name: r.Name, Slot: r.Slot, Status: r.Status, NodeVersion: info.NodeVersion,
		TargetVersion: r.TargetVersion, TargetSetAt: r.TargetSetAt, NodeUpgrade: info.NodeUpgrade,
		Isolated: info.Isolated, AppliedSeq: r.AppliedSeq, Head: r.Head, OpenQuarantine: r.OpenQuarantine,
		DNSWithdrawn: r.DNSWithdrawn, DNSHold: r.DNSHold,
	}
	// 0 is what a node without a catalogue sends, never a version.
	if info.CatalogVersion > 0 {
		v := info.CatalogVersion
		s.CatalogVersion = &v
	}
	for _, u := range info.Upstreams {
		s.Resolves = s.Resolves || u.Healthy
	}
	if r.GlobalRole != "" {
		role := r.GlobalRole
		s.GlobalRole = &role
	}
	for _, b := range info.Bundles {
		if b.Kind == "node" && b.InstalledVersion > 0 {
			v := b.InstalledVersion
			s.RunningVersion = &v
		}
	}
	if r.LastHeartbeatAt != nil {
		age := int64(now.Sub(*r.LastHeartbeatAt) / time.Second)
		if age < 0 {
			age = 0
		}
		s.HeartbeatAgeS = &age
	}
	return s
}

func runNodes(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "nodes")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("nodes takes no argument")
	}
	var rows []store.NodeUpgradeRow
	err = withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
			rows, err = g.NodeUpgradeRows()
			return err
		})
	})
	if err != nil {
		return err
	}
	now := env.Now()
	out := make([]nodeState, 0, len(rows)) // `[]` for no node and never `null`, which the host tool refuses as no answer
	for _, r := range rows {
		out = append(out, nodeStateOf(r, now))
	}
	return json.NewEncoder(env.Stdout).Encode(out)
}

// refusedError is a refusal the database decided: the command asked, nothing changed, and the word says why. It ends with ExitRefused so a
// wrapper can tell it from a failure.
type refusedError string

func (e refusedError) Error() string { return "refused: " + string(e) }

// nodeTargetResult is what `node-target` prints on stdout, for the host tool to read: the word of the answer, whatever it was.
type nodeTargetResult struct {
	Node    string `json:"node"`
	Target  *int64 `json:"target"`
	Outcome string `json:"outcome"`
}

func runNodeTarget(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "node-target")
	var clear bool
	fs.BoolVar(&clear, "clear", false, "clear the target of the node")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	const usageText = "node-target takes NODE VERSION, or NODE --clear"
	if len(pos) < 1 || len(pos) > 2 || (clear && len(pos) != 1) || (!clear && len(pos) != 2) {
		return usageErr(usageText)
	}
	node, err := uuid.Parse(pos[0])
	if err != nil || node == uuid.Nil {
		return usageErr("node-target: NODE is the id that `nodes` prints")
	}
	var version *int64
	if !clear {
		v, err := strconv.ParseUint(pos[1], 10, 64)
		// The bound is the wire's: a target above it would be sent as no target, and the node would never be told.
		if err != nil || v == 0 || v > wire.MaxBundleVersion {
			return usageErr("node-target: VERSION is a number from 1 to %d", uint64(wire.MaxBundleVersion))
		}
		x := int64(v)
		version = &x
	}
	var outcome string
	err = withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			// The rows are locked before the function runs so that what is read here is what the function sees.
			before, err := g.NodeTargetLocked(node)
			if err != nil {
				return err
			}
			if outcome, err = g.AdminSetNodeTarget(node, version); err != nil {
				return err
			}
			if outcome != "ok" {
				return nil // nothing changed, so nothing is audited
			}
			if version == nil && before == nil {
				// The function answers ok to a clear of a target that was never set and moves nothing, not even target_set_at. A row for it
				// would read in the chain as a clear that starts the ten minutes of the next raise, which it does not.
				return nil
			}
			// The function writes no row (no_trail); the row is appended in the transaction of the change, so the target cannot commit without it.
			ev := audit.NodeTarget{Node: node, Cleared: version == nil}
			if version != nil {
				ev.Version = *version
			}
			_, err = audit.Admin(g, env.Now(), uuid.Nil, netip.Addr{}, ev)
			return err
		})
	})
	if err != nil {
		return err
	}
	if encErr := json.NewEncoder(env.Stdout).Encode(nodeTargetResult{Node: node.String(), Target: version, Outcome: outcome}); encErr != nil {
		return fmt.Errorf("node-target: %w", encErr)
	}
	if outcome != "ok" {
		return refusedError(outcome)
	}
	return nil
}
