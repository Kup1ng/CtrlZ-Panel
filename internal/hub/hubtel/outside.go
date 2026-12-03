package hubtel

import (
	"context"
	"net/netip"
	"sync"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hublimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// outMsg is one message an outside party can cause: exactly one field is set.
type wakeCh chan struct{}

type outMsg struct {
	learn   *hubv1.LearnedIP
	key     *hubv1.BlockKeyRequest
	unblock *hubv1.BlockUnblockRequest
}

type nodeQ struct {
	node uuid.UUID
	q    []outMsg
}

// outside is L10 (5.7): a queue of OutsideQueue messages per node, worked at OutsideRate a second per node at most, on the
// outside pool, which a flood of these messages can fill without touching any other pool.
type outside struct {
	t      *Telemetry
	rate   *hublimit.Keyed // per node, before anything is queued
	learn  *hublimit.Keyed // per Endpoint: LearnPerMinute
	keyAsk *hublimit.Keyed // per (node, Endpoint): BlockKeyPerMinute
	unblk  *hublimit.Keyed // per Endpoint: UnblockPerHour, and per node and Endpoint a burst of the same

	mu     sync.Mutex
	queues map[uuid.UUID]*nodeQ
	order  []uuid.UUID // nodes with something queued, in the order they began
	wake   wakeCh
}

func newOutside(t *Telemetry) *outside {
	return &outside{
		t:      t,
		rate:   hublimit.NewKeyed(OutsideRate, OutsideRate, t.cfg.Now),
		learn:  hublimit.NewKeyed(float64(LearnPerMinute)/60, LearnPerMinute, t.cfg.Now),
		keyAsk: hublimit.NewKeyed(float64(BlockKeyPerMinute)/60, BlockKeyPerMinute, t.cfg.Now),
		unblk:  hublimit.NewKeyed(float64(UnblockPerHour)/3600, UnblockPerHour, t.cfg.Now),
		queues: make(map[uuid.UUID]*nodeQ),
		wake:   make(wakeCh, 4),
	}
}

// offer queues a message of a node, or drops and counts it. It runs on the reader of the Control stream.
func (o *outside) offer(node uuid.UUID, m outMsg) {
	if !o.rate.Allow(node.String()) {
		o.t.dropOutsideRate.add()
		return
	}
	o.mu.Lock()
	nq := o.queues[node]
	if nq == nil {
		nq = &nodeQ{node: node}
		o.queues[node] = nq
	}
	if len(nq.q) >= OutsideQueue {
		o.mu.Unlock()
		o.t.dropOutsideFull.add()
		return
	}
	if len(nq.q) == 0 {
		o.order = append(o.order, node)
	}
	nq.q = append(nq.q, m)
	o.mu.Unlock()
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// take returns the next message, serving the nodes in turn so one node's backlog does not starve another's.
func (o *outside) take() (uuid.UUID, outMsg, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.order) > 0 {
		n := o.order[0]
		o.order = o.order[1:]
		nq := o.queues[n]
		if nq == nil || len(nq.q) == 0 {
			continue
		}
		m := nq.q[0]
		nq.q = nq.q[1:]
		if len(nq.q) > 0 {
			o.order = append(o.order, n)
		} else {
			delete(o.queues, n)
		}
		return n, m, true
	}
	return uuid.Nil, outMsg{}, false
}

func (o *outside) worker(ctx context.Context) {
	for {
		for {
			n, m, ok := o.take()
			if !ok {
				break
			}
			o.handle(ctx, n, m)
			if ctx.Err() != nil {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-o.wake:
		}
	}
}

// Drain works every queued message on the caller's goroutine; tests use it instead of the workers.
func (t *Telemetry) Drain(ctx context.Context) {
	for {
		n, m, ok := t.out.take()
		if !ok {
			return
		}
		t.out.handle(ctx, n, m)
	}
}

func (o *outside) handle(ctx context.Context, node uuid.UUID, m outMsg) {
	if o.t.cfg.Outside == nil {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	switch {
	case m.learn != nil:
		o.handleLearn(wctx, node, m.learn)
	case m.key != nil:
		o.handleKey(wctx, node, m.key)
	case m.unblock != nil:
		o.handleUnblock(wctx, node, m.unblock)
	}
}

func (o *outside) handleLearn(ctx context.Context, node uuid.UUID, l *hubv1.LearnedIP) {
	t := o.t
	// A learned address is a DoH one: encrypted DNS over TCP port 853 or QUIC proves nothing about a device behind a shared
	// address, and the node never sends them (7.6); one that arrives is dropped (a hub that took `dot` is a mutant).
	if l.Protocol != commonv1.Protocol_PROTOCOL_DOH && l.Protocol != commonv1.Protocol_PROTOCOL_DOH3 {
		t.dropLearnProto.add()
		return
	}
	ep, err := uuid.FromBytes(l.EndpointId)
	src, ok := netip.AddrFromSlice(l.SourceIp)
	if err != nil || !ok {
		t.dropLearnProto.add()
		return
	}
	now := t.cfg.Now()
	if t.cfg.Directory == nil || !t.cfg.Directory.Allowed(ep, node, now) {
		t.dropPair.add()
		return
	}
	if !o.learn.Allow(ep.String()) {
		t.dropLearnRate.add()
		return
	}
	tenants, err := t.cfg.Outside.HubEndpointTenants(ctx, []uuid.UUID{ep})
	tn, found := tenants[ep]
	if err != nil || !found {
		t.dropNoTenant.add()
		return
	}
	out, err := t.cfg.Outside.HubLearnIP(ctx, tn, store.HubLearn{Endpoint: ep, Source: src, Node: node})
	if err != nil {
		return
	}
	switch out {
	case store.LearnWritten, store.LearnRefreshed:
		t.wroteLearned.add()
	case store.LearnOverCap:
		t.dropLearnCap.add()
	}
}

// protocolName is the text of observed_protocol.
func protocolName(p commonv1.Protocol) string {
	switch p {
	case commonv1.Protocol_PROTOCOL_UDP:
		return "udp"
	case commonv1.Protocol_PROTOCOL_TCP:
		return "tcp"
	case commonv1.Protocol_PROTOCOL_DOH:
		return "doh"
	case commonv1.Protocol_PROTOCOL_DOH3:
		return "doh3"
	case commonv1.Protocol_PROTOCOL_DOT:
		return "dot"
	case commonv1.Protocol_PROTOCOL_DOQ:
		return "doq"
	}
	return ""
}

// The limits of what a block page can make a node ask (L10, D31). The node bounds its own asks too; these hold when a node is
// stolen or buggy.
const (
	// BlockKeyPerMinute is how many intermediates one node may ask for one Endpoint in a minute.
	BlockKeyPerMinute = 6
	// UnblockPerHour is how many unblock requests one Endpoint may file in an hour, whatever node relays them: the node holds 60 an
	// hour per Endpoint already (10.4), so this is the same number seen from the hub.
	UnblockPerHour = 60
)

// handleKey answers a BlockKeyRequest (10.3): an active node of the Endpoint's pair gets the intermediate of the Endpoint's account
// when the account has a root under the key the hub holds. The account is the Endpoint's own, found by the hub, never one the node
// names. Every refusal is a counter and no message: the node asks again when it needs the key.
func (o *outside) handleKey(ctx context.Context, node uuid.UUID, r *hubv1.BlockKeyRequest) {
	t := o.t
	ep, err := uuid.FromBytes(r.EndpointId)
	bo, hasBO := t.cfg.Outside.(BlockOutsideStore)
	if err != nil || t.cfg.BlockKeys == nil || t.cfg.Outside == nil || !hasBO {
		t.dropBlockKey.add()
		return
	}
	if t.cfg.Directory == nil || !t.cfg.Directory.Allowed(ep, node, t.cfg.Now()) {
		t.dropPair.add()
		return
	}
	if !o.keyAsk.Allow(node.String() + ep.String()) {
		t.dropBlockKey.add()
		return
	}
	tenants, err := t.cfg.Outside.HubEndpointTenants(ctx, []uuid.UUID{ep})
	tn, found := tenants[ep]
	if err != nil || !found {
		t.dropNoTenant.add()
		return
	}
	der, spki, ok, err := bo.HubBlockRootCert(ctx, tn)
	if err != nil || !ok || !t.cfg.BlockKeys.Present(tn, spki) {
		t.dropBlockKey.add()
		return
	}
	if err := t.cfg.BlockKeys.Send(ctx, node, tn, der); err != nil {
		t.dropBlockKey.add()
		return
	}
	t.sentBlockKey.add()
}

// handleUnblock files an unblock request typed on a block page (10.5). The tenant is the Endpoint's own, and the profile must be
// that tenant's: the foreign key refuses another account's, so a request with A's Endpoint and B's profile writes nothing.
func (o *outside) handleUnblock(ctx context.Context, node uuid.UUID, r *hubv1.BlockUnblockRequest) {
	t := o.t
	ep, err1 := uuid.FromBytes(r.EndpointId)
	profile, err2 := uuid.FromBytes(r.ProfileId)
	n, err3 := names.FromCanonicalWire(r.QnameWire)
	bo, hasBO := t.cfg.Outside.(BlockOutsideStore)
	if err1 != nil || err2 != nil || err3 != nil || n.IsRoot() || t.cfg.Outside == nil || !hasBO {
		t.dropUnblock.add()
		return
	}
	if t.cfg.Directory == nil || !t.cfg.Directory.Allowed(ep, node, t.cfg.Now()) {
		t.dropPair.add()
		return
	}
	if !o.unblk.Allow(ep.String()) {
		t.dropUnblock.add()
		return
	}
	tenants, err := t.cfg.Outside.HubEndpointTenants(ctx, []uuid.UUID{ep})
	tn, found := tenants[ep]
	if err != nil || !found {
		t.dropNoTenant.add()
		return
	}
	out, err := bo.HubUnblockAdd(ctx, tn, store.HubUnblock{Endpoint: ep, Profile: profile, QName: n.String(), Message: r.Message})
	switch {
	case err != nil:
		t.dropUnblock.add()
	case out == store.UnblockAdded:
		t.wroteUnblock.add()
	case out == store.UnblockOverCap:
		t.dropUnblockCap.add()
	}
}
