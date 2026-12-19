package hub

import (
	"sync/atomic"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
)

// teeIntake hands each message of a Control stream to every intake in turn. Each one's Offer does not block (hubctl.Intake), so the
// reader's contract holds for the whole list.
type teeIntake []hubctl.Intake

func (t teeIntake) Offer(node uuid.UUID, m *hubv1.NodeMessage) {
	for _, i := range t {
		i.Offer(node, m)
	}
}

// domainTestRouter names the nodes a Domain Test of an Endpoint may run on (p5-analytics 10.2 step 2): the node `zone.Target` names for the
// Endpoint's pair, then the other node of that pair. The table is the one the hub last signed and pushed (it carries the withdrawal
// flags, so a node the zone has moved the name away from is not the first choice), else the latest membership of the log view.
type domainTestRouter struct{ h *Hub }

// builtTable is a zone.Table and the table it was built from, so the build runs once for each table the hub signs and not once a poll.
type builtTable struct {
	from any
	tbl  *zone.Table
}

func (r domainTestRouter) table() *zone.Table {
	h := r.h
	var key any
	var pt *policyv1.PairTable
	if h.fail != nil {
		if env := h.fail.Push(); env != nil {
			key = env
			pt = &policyv1.PairTable{}
			if proto.Unmarshal(env.Payload, pt) != nil {
				pt = nil
			}
		}
	}
	if pt == nil {
		t, _, found := h.view.Membership()
		if !found {
			return nil
		}
		key, pt = t, t
	}
	if c := h.domtestTable.Load(); c != nil && c.from == key {
		return c.tbl
	}
	t, err := zone.Build(wire.ZoneInput(pt))
	if err != nil {
		return nil
	}
	h.domtestTable.Store(&builtTable{from: key, tbl: t})
	return t
}

// Route is hubdomtest.Router.
func (r domainTestRouter) Route(endpoint uuid.UUID) []uuid.UUID {
	t := r.table()
	if t == nil {
		return nil
	}
	var pid zone.PairID
	if b, ok := r.h.view.PairID(endpoint); ok && len(b) == len(pid) {
		copy(pid[:], b)
	}
	var out []uuid.UUID
	if n, ok := zone.Target(t, pid, zone.Local{}); ok {
		out = append(out, uuid.UUID(n.ID))
	}
	// The pair of an unknown id is the global pair (zone.Target step 2), so the second node is read the same way.
	p, ok := t.Pairs[pid]
	if !ok {
		p, ok = t.Pairs[t.Global]
	}
	if ok {
		for _, id := range []zone.NodeID{p.Primary, p.Fallback} {
			if id == p.Fallback && !p.HasFallback {
				continue
			}
			u := uuid.UUID(id)
			if len(out) == 0 || out[0] != u {
				out = append(out, u)
			}
		}
	}
	return out
}

// domtestTableBox is the field type of Hub.domtestTable.
type domtestTableBox = atomic.Pointer[builtTable]
