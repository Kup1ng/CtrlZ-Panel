package adminapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The resolver document and the bind addresses of a node (p4b-proxy 8, 9.1, 13.1). The rows are the ones P4 made (node_upstreams,
// node_resolver_rules, nodes.resolve_mode); the hub reads them for NodeConfig, so a save here reaches the node at the hub's next pass.

func errResolver(code, field, reason string) *httpx.Error {
	status := http.StatusUnprocessableEntity
	if code == httpx.CodeViaLocationUnavailable || code == httpx.CodeUpstreamLoop {
		status = http.StatusConflict
	}
	return httpx.New(status, code).WithFields(httpx.FieldError{Name: field, Code: reason})
}

// resolverFromRequest reads the request into the document the checks judge. A value that does not parse is a refusal of its own field; the
// checks of nodeadmin.Check then judge the rest.
func resolverFromRequest(b gen.ResolverRequest) (nodeadmin.Resolver, *httpx.Error) {
	doc := nodeadmin.Resolver{Mode: string(b.Mode)}
	for gi, g := range b.Groups {
		og := nodeadmin.Group{Name: g.Name}
		for ui, u := range g.Upstreams {
			f := "groups/" + strconv.Itoa(gi) + "/upstreams/" + strconv.Itoa(ui)
			ou := nodeadmin.Upstream{Kind: string(u.Kind), Address: u.Address, Trusted: u.Trusted != nil && *u.Trusted}
			if u.Id != nil {
				ou.ID = *u.Id
			}
			if u.ViaLocationId != nil {
				ou.Via = *u.ViaLocationId
			}
			if u.TlsName != nil {
				ou.TLSName = *u.TlsName
			}
			if u.TimeoutMs != nil {
				ou.TimeoutMS = *u.TimeoutMs
			}
			if u.HealthIntervalS != nil {
				ou.HealthSec = *u.HealthIntervalS
			}
			if u.BootstrapIp != nil {
				a, err := nodeadmin.ParseAddr(*u.BootstrapIp)
				if err != nil {
					return doc, errResolver(httpx.CodeResolverInvalid, f+"/bootstrap_ip", "invalid")
				}
				ou.Bootstrap = a
			}
			og.Upstreams = append(og.Upstreams, ou)
		}
		doc.Groups = append(doc.Groups, og)
	}
	for _, r := range b.Rules {
		or := nodeadmin.Rule{Group: r.Group, Final: r.FinalDefault != nil && *r.FinalDefault}
		if r.MatchType != nil {
			or.MatchType = string(*r.MatchType)
		}
		if r.MatchValue != nil {
			or.MatchValue = *r.MatchValue
		}
		doc.Rules = append(doc.Rules, or)
	}
	return doc, nil
}

// upstreamHealth is what the node reported of one resolve path (nodes.version_info.upstreams, written by the hub from Heartbeat.upstreams).
type upstreamHealth struct {
	healthy bool
	latency int
}

// parseUpstreamHealth reads the health list by id (32 hex characters). A field of another type than the expected one is left out, as the
// other readers of version_info do, so a change on the hub's side shows as a missing value and never as an error of the page.
func parseUpstreamHealth(raw []byte) map[string]upstreamHealth {
	var m struct {
		Upstreams []struct {
			ID      string `json:"id"`
			Healthy *bool  `json:"healthy"`
			Latency *int   `json:"latency_ms"`
		} `json:"upstreams"`
	}
	out := map[string]upstreamHealth{}
	if json.Unmarshal(raw, &m) != nil {
		return out
	}
	for i, u := range m.Upstreams {
		if i == 64 || len(u.ID) != 32 || !isLowerHex(u.ID) || u.Healthy == nil {
			continue
		}
		h := upstreamHealth{healthy: *u.Healthy}
		if u.Latency != nil && *u.Latency >= 0 && *u.Latency <= 1<<31-1 {
			h.latency = *u.Latency
		}
		out[u.ID] = h
	}
	return out
}

func healthView(h upstreamHealth) *gen.ResolverHealth {
	return &gen.ResolverHealth{Healthy: h.healthy, LatencyMs: h.latency}
}

// resolverView reads the document of a node and what the page needs beside it. Called inside the route's transaction, so the answer of a
// save is what was stored.
func resolverView(g store.GlobalTx, n store.NodeRow) (gen.NodeResolver, error) {
	mode, _, err := g.NodeResolverMode(n.ID)
	if err != nil {
		return gen.NodeResolver{}, err
	}
	ups, err := g.NodeUpstreamsOf(n.ID)
	if err != nil {
		return gen.NodeResolver{}, err
	}
	rules, err := g.NodeRulesOf(n.ID)
	if err != nil {
		return gen.NodeResolver{}, err
	}
	locs, err := g.LocationsAll()
	if err != nil {
		return gen.NodeResolver{}, err
	}
	avail, err := g.LocationAvailAll()
	if err != nil {
		return gen.NodeResolver{}, err
	}
	have := map[uuid.UUID]bool{}
	for _, a := range avail {
		if a.Node == n.ID {
			have[a.Location] = true
		}
	}
	byID := map[uuid.UUID]store.AdminLocation{}
	out := gen.NodeResolver{Mode: gen.NodeResolverMode(mode), Groups: []gen.ResolverGroup{}, Rules: []gen.ResolverRule{}, AvailableLocations: []gen.XrayLocation{}}
	for _, l := range locs {
		byID[l.ID] = l
		if have[l.ID] {
			out.AvailableLocations = append(out.AvailableLocations, locationView(l))
		}
	}
	health := parseUpstreamHealth(n.VersionInfo)
	var cur *gen.ResolverGroup
	for _, u := range ups { // by group name, then position
		if cur == nil || cur.Name != u.Group {
			out.Groups = append(out.Groups, gen.ResolverGroup{Name: u.Group, Upstreams: []gen.ResolverUpstream{}})
			cur = &out.Groups[len(out.Groups)-1]
		}
		v := gen.ResolverUpstream{Id: u.ID, Kind: gen.ResolverUpstreamKind(u.Kind), Address: u.Address, TimeoutMs: u.TimeoutMS,
			HealthIntervalS: u.HealthSec, Trusted: u.Trusted, TlsName: nonEmpty(u.TLSName), BootstrapIp: addrText(u.Bootstrap)}
		if u.Via != nil {
			v.ViaLocationId = u.Via
			if l, ok := byID[*u.Via]; ok {
				lv := locationView(l)
				v.ViaLocation = &lv
			}
		}
		if h, ok := health[hex.EncodeToString(u.ID[:])]; ok {
			v.Health = healthView(h)
		}
		cur.Upstreams = append(cur.Upstreams, v)
	}
	for _, r := range rules {
		v := gen.ResolverRule{Group: r.Group}
		if r.Final {
			v.FinalDefault = ptr(true)
		} else {
			mt := gen.ResolverRuleMatchType(r.MatchType)
			v.MatchType, v.MatchValue = &mt, nonEmpty(r.MatchValue)
		}
		out.Rules = append(out.Rules, v)
	}
	{
		local := wire.LocalUnboundID()
		if h, ok := health[hex.EncodeToString(local[:])]; ok {
			out.LocalUnbound = healthView(h)
		}
	}
	out.ReportedAt = timePtr(n.LastHeartbeatAt)
	return out, nil
}

// GetNodeResolver is GET /nodes/{id}/resolver.
func (s *Server) GetNodeResolver(ctx context.Context, req gen.GetNodeResolverRequestObject) (gen.GetNodeResolverResponseObject, error) {
	var out gen.NodeResolver
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		n, ok, err := g.NodeGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		out, err = resolverView(g, n)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetNodeResolver200JSONResponse(out), nil
}

// PutNodeResolver is PUT /nodes/{id}/resolver (8.1): one transaction replaces the node's rows. The advisory lock of the loop rule comes
// first, as in the address edit, so the answer to "is this address a node's" holds until the rows are written; the node row is locked after
// it, which orders two admins editing one node.
func (s *Server) PutNodeResolver(ctx context.Context, req gen.PutNodeResolverRequestObject) (gen.PutNodeResolverResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	doc, herr := resolverFromRequest(*req.Body)
	if herr != nil {
		return nil, herr
	}
	var out gen.NodeResolver
	err = s.global(ctx, func(g store.GlobalTx) error {
		if err := g.NodeUpstreamsLock(); err != nil {
			return err
		}
		n, ok, err := g.NodeFormLock(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if n.Status == "revoked" {
			return errNodeState()
		}
		// A geosite tag is judged against the catalog: the slugs the document names are looked up before the check, which is pure.
		tags := map[string]bool{}
		for _, r := range doc.Rules {
			if r.MatchType != "geosite" {
				continue
			}
			tag := strings.TrimPrefix(r.MatchValue, "geosite:")
			if _, seen := tags[tag]; seen || tag == "ir" || tag == "" {
				continue
			}
			known, err := g.GeositeKnown(tag)
			if err != nil {
				return err
			}
			tags[tag] = known
		}
		checked, prob := nodeadmin.Check(doc, func(tag string) bool { return tags[tag] })
		if prob != nil {
			return errResolver(prob.Code, prob.Field, prob.Reason)
		}
		have, err := g.NodeUpstreamIDs(req.Id)
		if err != nil {
			return err
		}
		viaOK := map[uuid.UUID]bool{}
		var ups []store.UpstreamIn
		for gi, grp := range checked.Groups {
			for ui, u := range grp.Upstreams {
				f := "groups/" + strconv.Itoa(gi) + "/upstreams/" + strconv.Itoa(ui)
				if u.ID != uuid.Nil && !have[u.ID] {
					// An id that is not this node's is never kept: it could name another node's row.
					return errResolver(httpx.CodeResolverInvalid, f+"/id", "unknown")
				}
				if u.Via != uuid.Nil {
					ok, seen := viaOK[u.Via]
					if !seen {
						if ok, err = g.LocationAvailable(req.Id, u.Via); err != nil {
							return err
						}
						viaOK[u.Via] = ok
					}
					if !ok {
						return errResolver(httpx.CodeViaLocationUnavailable, f+"/via_location_id", "unavailable")
					}
				}
				if a := nodeadmin.LoopAddr(u); a.IsValid() {
					if held, err := g.NodeAddressHeld(a); err != nil {
						return err
					} else if held {
						return errResolver(httpx.CodeUpstreamLoop, f+"/"+nodeadmin.LoopField(u), "loop")
					}
				}
				ups = append(ups, store.UpstreamIn{ID: u.ID, Group: grp.Name, Position: ui, Kind: u.Kind, Address: u.Address, Bootstrap: u.Bootstrap,
					TLSName: u.TLSName, TimeoutMS: u.TimeoutMS, HealthSec: u.HealthSec, Trusted: u.Trusted, Via: u.Via})
			}
		}
		// The same id twice would update one row twice and leave the second place empty.
		seenID := map[uuid.UUID]bool{}
		for _, u := range ups {
			if u.ID != uuid.Nil {
				if seenID[u.ID] {
					return errResolver(httpx.CodeResolverInvalid, "groups", "duplicate")
				}
				seenID[u.ID] = true
			}
		}
		rules := make([]store.ResolverRuleRow, 0, len(checked.Rules))
		for i, r := range checked.Rules {
			rules = append(rules, store.ResolverRuleRow{Position: i, MatchType: r.MatchType, MatchValue: r.MatchValue, Group: r.Group, Final: r.Final})
		}
		if err := g.NodeResolverReplace(req.Id, checked.Mode, ups, rules); err != nil {
			return err
		}
		// Check has judged the mode already; the parse is the one way a text becomes the audit's closed value.
		auditMode, ok := audit.ParseResolveMode(checked.Mode)
		if !ok {
			return httpx.BadRequest()
		}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeResolverUpdate{
			Node: req.Id, Mode: auditMode, Groups: len(checked.Groups), Upstreams: len(ups), Rules: len(rules),
		}); err != nil {
			return err
		}
		row, _, err := g.NodeGet(req.Id)
		if err != nil {
			return err
		}
		out, err = resolverView(g, row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.PutNodeResolver200JSONResponse(out), nil
}

// PutNodeBindAddresses is PUT /nodes/{id}/bind-addresses (9.1). The bind addresses never enter the PairTable and the advertised ones are
// untouched, so no table is judged (as PATCH /nodes/{id} judges none, p4-nodes 9.2), no pair job is queued and no address is given up; the hub
// sends the next NodeConfig when it reads the row again. A bind address may be private (1:1 NAT) but must be one a socket can bind, and it
// may not be an address an upstream names (SC 5.2a, Loops).
func (s *Server) PutNodeBindAddresses(ctx context.Context, req gen.PutNodeBindAddressesRequestObject) (gen.PutNodeBindAddressesResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	dns, err := nodeadmin.ParseAddr(req.Body.DnsBindIp)
	if err != nil || nodeadmin.CheckBind(dns) != nil {
		return nil, errAddress("dns_bind_ip")
	}
	proxy, err := nodeadmin.ParseAddr(req.Body.ProxyBindIp)
	if err != nil || nodeadmin.CheckBind(proxy) != nil {
		return nil, errAddress("proxy_bind_ip")
	}
	// The node refuses one address for both roles (its nftables render and the two :443 listeners would meet), and it keeps its last
	// config when it refuses, so the admin would see a saved row that never takes effect.
	if dns == proxy {
		return nil, errAddress("proxy_bind_ip")
	}
	var out gen.NodeView
	err = s.global(ctx, func(g store.GlobalTx) error {
		if err := g.NodeUpstreamsLock(); err != nil {
			return err
		}
		n, ok, err := g.NodeFormLock(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if n.Status == "revoked" {
			return errNodeState()
		}
		cur, ok, err := g.NodeGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		same := func(have *netip.Addr, want netip.Addr) bool { return have != nil && *have == want }
		dnsSame, proxySame := same(cur.DNSBind, dns), same(cur.ProxyBind, proxy)
		if dnsSame && proxySame {
			out, err = nodeViewOf(g, req.Id)
			return err
		}
		// An exact swap of the two roles cannot be applied by a live node: each role waits for the other to let go of its address, so
		// neither moves and bind_error stays dns_failed. Two changes through a third address reach the same end without the deadlock.
		if cur.DNSBind != nil && cur.ProxyBind != nil && *cur.DNSBind == proxy && *cur.ProxyBind == dns {
			return errAddress("dns_bind_ip")
		}
		// The node's own other addresses, as its validator would judge the NodeConfig that follows (wire.ValidateFreeAddrs).
		var freeBind, freeAdv, dnsAdv, proxyAdv netip.Addr
		if cur.FreeBind != nil && cur.FreeAdv != nil {
			freeBind, freeAdv = *cur.FreeBind, *cur.FreeAdv
		}
		if cur.DNSAdv != nil {
			dnsAdv = *cur.DNSAdv
		}
		if cur.ProxyAdv != nil {
			proxyAdv = *cur.ProxyAdv
		}
		if nodeadmin.CheckFreePair(freeBind, freeAdv, dns, dnsAdv, proxy, proxyAdv) != nil {
			return errAddress("free_bind_ip")
		}
		if !dnsSame {
			if loops, err := g.UpstreamLoops(dns); err != nil {
				return err
			} else if loops {
				return httpx.New(http.StatusConflict, httpx.CodeUpstreamLoop)
			}
		}
		if err := g.NodeSetBind(req.Id, dns, proxy); err != nil {
			return err
		}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeBindChange{
			Node: req.Id, DNSChanged: !dnsSame, ProxyChanged: !proxySame,
		}); err != nil {
			return err
		}
		out, err = nodeViewOf(g, req.Id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.PutNodeBindAddresses200JSONResponse(out), nil
}

// bindErrorOf reads version_info.bind_error, which the hub writes from Heartbeat.bind_error (p4b-proxy 11): one of four names, or "none". A
// value outside the list is left out, so a change on the hub's side shows as a missing value and never as an error of the page.
func bindErrorOf(raw []byte) *gen.NodeViewBindError {
	var m struct {
		BindError string `json:"bind_error"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	switch e := gen.NodeViewBindError(m.BindError); e {
	case gen.DnsNotLocal, gen.DnsFailed, gen.ProxyNotLocal, gen.ProxyFailed:
		return &e
	}
	return nil
}
