package adminapi

import (
	"context"
	"errors"
	"sort"
	"strconv"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/xraycore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// The location and Xray config routes of the admin (p4b-proxy 6.1, 7.3, 13.1). Every mutation is admin-fresh and audited with ids, the tag
// and the digest of the fragment, never the fragment. The one door out for a credential is POST /xray-configs/{id}:reveal.
//
// Lock order (rule lock-order): the locations_changed job first, because admin_jobs ranks before every table below it and a job that a
// newer change supersedes must end before any row is locked; then the node's row, then the config's row; the audit row last. A route
// that makes a location also holds the row of proxy_settings, which stands in for the advisory lock of 6.1 (store.LocationsLock).

// jobLocationsChanged is the kind of the job that recomputes the unavailable flags of the profiles that target a location (6.3). It is a
// function of the state after the change, so a newer change supersedes an unfinished one.
const jobLocationsChanged = "locations_changed"

const (
	maxNodeConfigs = 64
	maxNodeBytes   = 2 << 20
)

// queueLocationsChanged ends the unfinished job and queues the one that covers the state after this change. It must be the first
// statement of the transaction that queues the replacement.
func (s *Server) queueLocationsChanged(g store.GlobalTx, admin uuid.UUID) error {
	if _, err := g.AdminJobsSupersede(jobLocationsChanged); err != nil {
		return err
	}
	_, err := g.AdminJobInsert(jobLocationsChanged, nil, admin)
	return err
}

// resolveLocation finds the location of a key or makes it. The read comes first without the lock, so a key that exists takes none.
func resolveLocation(g store.GlobalTx, k locKey) (store.AdminLocation, error) {
	country, city, label := k.folded()
	if l, ok, err := g.LocationFind(country, city, label); err != nil || ok {
		return l, err
	}
	if err := g.LocationsLock(); err != nil {
		return store.AdminLocation{}, err
	}
	if l, ok, err := g.LocationFind(country, city, label); err != nil || ok {
		return l, err
	}
	return g.LocationInsert(k.country, k.city, k.label)
}

// findLocation is resolveLocation that makes nothing: the id of the key, or false.
func findLocation(g store.GlobalTx, k locKey) (store.AdminLocation, bool, error) {
	country, city, label := k.folded()
	return g.LocationFind(country, city, label)
}

func nodeWritable(n store.NodeRow) error {
	if n.Status == "revoked" {
		return errNodeState()
	}
	return nil
}

// readNodeConfigs reads a node's configs and reports as the list shows them.
func readNodeConfigs(g store.GlobalTx, node uuid.UUID) ([]gen.XrayConfigView, error) {
	rows, err := g.XrayConfigsOfNode(node)
	if err != nil {
		return nil, err
	}
	states, err := g.XrayStatesOfNode(node)
	if err != nil {
		return nil, err
	}
	out := make([]gen.XrayConfigView, 0, len(rows))
	for _, r := range rows {
		out = append(out, configView(r, states))
	}
	return out, nil
}

// ListNodeXrayConfigs is GET /nodes/{id}/xray-configs.
func (s *Server) ListNodeXrayConfigs(ctx context.Context, req gen.ListNodeXrayConfigsRequestObject) (gen.ListNodeXrayConfigsResponseObject, error) {
	out := gen.XrayConfigList{Items: []gen.XrayConfigView{}}
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		if _, ok, err := g.NodeGet(req.Id); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		items, err := readNodeConfigs(g, req.Id)
		out.Items = items
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ListNodeXrayConfigs200JSONResponse(out), nil
}

// RevealXrayConfig is POST /xray-configs/{id}:reveal. The fresh code is the route's own check; the audit row names the config and its
// node and nothing of what was read.
func (s *Server) RevealXrayConfig(ctx context.Context, req gen.RevealXrayConfigRequestObject) (gen.RevealXrayConfigResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.XrayConfigRevealed
	err = s.global(ctx, func(g store.GlobalTx) error {
		c, ok, err := g.XrayConfigGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		states, err := g.XrayStatesOfNode(c.NodeID)
		if err != nil {
			return err
		}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.XrayConfigReveal{Config: c.ID, Node: c.NodeID}); err != nil {
			return err
		}
		out = gen.XrayConfigRevealed{Config: configView(c, states), Fragment: prettyFragment(c.Fragment.Reveal())}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.RevealXrayConfig200JSONResponse(out), nil
}

// ParseXrayText is POST /xray-configs:parse. It writes nothing and holds no lock; the answer carries fragments, which is why the route is
// fresh like the reveal.
func (s *Server) ParseXrayText(ctx context.Context, req gen.ParseXrayTextRequestObject) (gen.ParseXrayTextResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	var out gen.XrayParseResult
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		n, ok, err := g.NodeGet(req.Body.NodeId)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		tbl, err := tableFor(n)
		if err != nil {
			return err
		}
		out, err = parseText(tbl, req.Body.Text)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ParseXrayText200JSONResponse(out), nil
}

// madeConfig is one config the routes wrote, for the audit row and the answer.
type madeConfig struct {
	id      uuid.UUID
	in      store.XrayConfigIn
	sha     string
	from    uuid.UUID
	changed bool
}

// CreateXrayConfigs is POST /nodes/{id}/xray-configs: all or none.
func (s *Server) CreateXrayConfigs(ctx context.Context, req gen.CreateXrayConfigsRequestObject) (gen.CreateXrayConfigsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	inputs := req.Body.Configs
	keys := make([]locKey, len(inputs))
	anyEnabled := false
	for i, in := range inputs {
		k, err := locationKey(in.Location, "configs/"+strconv.Itoa(i)+"/location")
		if err != nil {
			return nil, err
		}
		keys[i] = k
		anyEnabled = anyEnabled || in.Enabled
	}
	var out gen.XrayConfigList
	err = s.global(ctx, func(g store.GlobalTx) error {
		if anyEnabled {
			if err := s.queueLocationsChanged(g, p.AdminID); err != nil {
				return err
			}
		}
		n, err := lockedNode(g, req.Id)
		if err != nil {
			return err
		}
		if err := nodeWritable(n); err != nil {
			return err
		}
		tbl, err := tableFor(n)
		if err != nil {
			return err
		}
		rows, bytes, err := g.XrayConfigCount(req.Id)
		if err != nil {
			return err
		}
		if rows+len(inputs) > maxNodeConfigs {
			return errXray(httpx.CodeXrayConfigLimit, "configs", "too_many")
		}
		tags := map[string]bool{}
		var made []madeConfig
		for i, in := range inputs {
			field := "configs/" + strconv.Itoa(i)
			if tags[in.Tag] {
				return errXray(httpx.CodeTagTaken, field+"/tag", "taken")
			}
			tags[in.Tag] = true
			if taken, err := g.XrayTagTaken(req.Id, in.Tag, uuid.Nil); err != nil {
				return err
			} else if taken {
				return errXray(httpx.CodeTagTaken, field+"/tag", "taken")
			}
			var accept []string
			if in.AcceptUnknown != nil {
				accept = *in.AcceptUnknown
			}
			chk, err := checkFragment(tbl, in.Fragment, accept, in.AcceptLeftOut != nil && *in.AcceptLeftOut, field+"/fragment")
			if err != nil {
				return err
			}
			bytes += int64(chk.normal.Len())
			if bytes > maxNodeBytes {
				return errXray(httpx.CodeXrayConfigLimit, "configs", "too_large")
			}
			loc, err := resolveLocation(g, keys[i])
			if err != nil {
				return err
			}
			note := ""
			if in.Note != nil {
				note = *in.Note
			}
			cfg := store.XrayConfigIn{Node: req.Id, Location: loc.ID, Tag: in.Tag, Priority: in.Priority, Enabled: in.Enabled, Note: note,
				Fragment: chk.normal, SchemaVersion: chk.release, AcceptedUnknown: chk.used}
			id, err := g.XrayConfigInsert(cfg)
			if err != nil {
				return xrayWriteErr(err, field)
			}
			made = append(made, madeConfig{id: id, in: cfg})
		}
		for _, m := range made {
			c, ok, err := g.XrayConfigGet(m.id)
			if err != nil {
				return err
			}
			if !ok {
				return store.ErrConflict
			}
			if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), auditCreate(c)); err != nil {
				return err
			}
		}
		out.Items, err = readNodeConfigsOf(g, req.Id, made)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.CreateXrayConfigs201JSONResponse(out), nil
}

// readNodeConfigsOf reads the configs just made, in the order they were made.
func readNodeConfigsOf(g store.GlobalTx, node uuid.UUID, made []madeConfig) ([]gen.XrayConfigView, error) {
	all, err := readNodeConfigs(g, node)
	if err != nil {
		return nil, err
	}
	byID := map[uuid.UUID]gen.XrayConfigView{}
	for _, v := range all {
		byID[v.Id] = v
	}
	out := make([]gen.XrayConfigView, 0, len(made))
	for _, m := range made {
		if v, ok := byID[m.id]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

func auditCreate(c store.XrayConfig) audit.XrayConfigCreate {
	return audit.XrayConfigCreate{Config: c.ID, Node: c.NodeID, Tag: audit.XrayTagOf(c.Tag), Priority: c.Priority, Enabled: c.Enabled,
		Unknown: auditPaths(c.AcceptedUnknown)}
}

func auditPaths(in []string) []audit.XrayPath {
	out := make([]audit.XrayPath, 0, len(in))
	for _, p := range in {
		out = append(out, audit.XrayPathOf(p))
	}
	return out
}

// lockedNode locks a node's row and reads it back whole, or says it is gone.
func lockedNode(g store.GlobalTx, id uuid.UUID) (store.NodeRow, error) {
	if _, ok, err := g.NodeFormLock(id); err != nil {
		return store.NodeRow{}, err
	} else if !ok {
		return store.NodeRow{}, httpx.NotFound()
	}
	n, ok, err := g.NodeGet(id)
	if err != nil {
		return store.NodeRow{}, err
	}
	if !ok {
		return store.NodeRow{}, httpx.NotFound()
	}
	return n, nil
}

// xrayWriteErr maps what the database refuses on a config: the tag taken (a race the lock should have made impossible) and the limits
// of the trigger of 3.2 item 2.
//
// field is the place of the config in a list request ("configs/0"), or empty for the single config of a PUT, whose fields are named bare:
// the page maps "tag" to the input and would never match "/tag".
func xrayWriteErr(err error, field string) error {
	tagField, limitField := "tag", "config"
	if field != "" {
		tagField, limitField = field+"/tag", field
	}
	switch {
	case errors.Is(err, store.ErrConflict):
		return errXray(httpx.CodeTagTaken, tagField, "taken")
	case errors.Is(err, store.ErrConstraint):
		return errXray(httpx.CodeXrayConfigLimit, limitField, "refused")
	}
	return err
}

// UpdateXrayConfig is PUT /xray-configs/{id}.
func (s *Server) UpdateXrayConfig(ctx context.Context, req gen.UpdateXrayConfigRequestObject) (gen.UpdateXrayConfigResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := *req.Body
	key, err := locationKey(b.Location, "location")
	if err != nil {
		return nil, err
	}
	var out gen.XrayConfigWritten
	err = s.global(ctx, func(g store.GlobalTx) error {
		// A read without a lock decides whether availability can change at all, so a change of the note or the priority ends no job.
		// The row is locked below and the decision confirmed: if another admin changed the switch or the location meanwhile, this one
		// retries.
		pre, ok, err := g.XrayConfigGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		target, found, err := findLocation(g, key)
		if err != nil {
			return err
		}
		moves := !found || target.ID != pre.Location.ID
		if pre.Enabled != b.Enabled || (moves && (pre.Enabled || b.Enabled)) {
			if err := s.queueLocationsChanged(g, p.AdminID); err != nil {
				return err
			}
		}
		n, err := lockedNode(g, pre.NodeID)
		if err != nil {
			return err
		}
		if err := nodeWritable(n); err != nil {
			return err
		}
		if ok, err := g.XrayConfigLock(req.Id); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		cur, ok, err := g.XrayConfigGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if cur.Enabled != pre.Enabled || cur.Location.ID != pre.Location.ID || cur.NodeID != pre.NodeID {
			return store.ErrConflict
		}
		if cur.Tag != b.Tag {
			if taken, err := g.XrayTagTaken(cur.NodeID, b.Tag, cur.ID); err != nil {
				return err
			} else if taken {
				return errXray(httpx.CodeTagTaken, "tag", "taken")
			}
		}
		in := store.XrayConfigIn{Node: cur.NodeID, Tag: b.Tag, Priority: b.Priority, Enabled: b.Enabled}
		if b.Note != nil {
			in.Note = *b.Note
		}
		if b.Fragment != nil {
			tbl, err := tableFor(n)
			if err != nil {
				return err
			}
			var accept []string
			if b.AcceptUnknown != nil {
				accept = *b.AcceptUnknown
			}
			chk, err := checkFragment(tbl, *b.Fragment, accept, b.AcceptLeftOut != nil && *b.AcceptLeftOut, "fragment")
			if err != nil {
				return err
			}
			in.Fragment, in.SchemaVersion, in.AcceptedUnknown = chk.normal, chk.release, chk.used
			if in.AcceptedUnknown == nil {
				in.AcceptedUnknown = []string{}
			}
		}
		oldAvail, err := g.LocationAvailable(cur.NodeID, cur.Location.ID)
		if err != nil {
			return err
		}
		peerHas := false
		if oldAvail {
			if peerHas, err = g.LocationPeerHas(cur.NodeID, cur.Location.ID); err != nil {
				return err
			}
		}
		loc, err := resolveLocation(g, key)
		if err != nil {
			return err
		}
		in.Location = loc.ID
		if err := g.XrayConfigUpdate(cur.ID, in); err != nil {
			return xrayWriteErr(err, "")
		}
		newAvail, err := g.LocationAvailable(cur.NodeID, cur.Location.ID)
		if err != nil {
			return err
		}
		next, ok, err := g.XrayConfigGet(cur.ID)
		if err != nil {
			return err
		}
		if !ok {
			return store.ErrConflict
		}
		ev := audit.XrayConfigUpdate{Config: next.ID, Node: next.NodeID, Tag: audit.XrayTagOf(next.Tag), Priority: next.Priority, Enabled: next.Enabled,
			FragmentChanged: next.SHA256 != cur.SHA256, Unknown: auditPaths(next.AcceptedUnknown)}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), ev); err != nil {
			return err
		}
		states, err := g.XrayStatesOfNode(next.NodeID)
		if err != nil {
			return err
		}
		viaLost, err := exitLost(g, cur.NodeID, cur.Location.ID, oldAvail, newAvail)
		if err != nil {
			return err
		}
		out = gen.XrayConfigWritten{Config: configView(next, states), LocationRemoved: oldAvail && !newAvail && peerHas, ResolverUsesLocation: viaLost}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.UpdateXrayConfig200JSONResponse(out), nil
}

// exitLost says a change took from the node a location its own resolver goes out through. Asked in the transaction of the change,
// which holds the node's lock as PUT /nodes/{id}/resolver does, so the two cannot pass each other. It does not ask the pair: the
// exit is dialled on the node itself, so the peer having the location saves nothing.
func exitLost(g store.GlobalTx, node, location uuid.UUID, had, has bool) (bool, error) {
	if !had || has {
		return false, nil
	}
	return g.ResolverUsesLocation(node, location)
}

// DeleteXrayConfig is DELETE /xray-configs/{id}: 204, or 200 when the node lost a location that its pair still had (location_removed)
// or that its own resolver goes out through (resolver_uses_location).
func (s *Server) DeleteXrayConfig(ctx context.Context, req gen.DeleteXrayConfigRequestObject) (gen.DeleteXrayConfigResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	removed, viaLost := false, false
	err = s.global(ctx, func(g store.GlobalTx) error {
		pre, ok, err := g.XrayConfigGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if pre.Enabled {
			if err := s.queueLocationsChanged(g, p.AdminID); err != nil {
				return err
			}
		}
		if _, err := lockedNode(g, pre.NodeID); err != nil {
			return err
		}
		if ok, err := g.XrayConfigLock(req.Id); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		cur, ok, err := g.XrayConfigGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if cur.Enabled != pre.Enabled {
			return store.ErrConflict
		}
		oldAvail, err := g.LocationAvailable(cur.NodeID, cur.Location.ID)
		if err != nil {
			return err
		}
		peerHas := false
		if oldAvail {
			if peerHas, err = g.LocationPeerHas(cur.NodeID, cur.Location.ID); err != nil {
				return err
			}
		}
		if err := g.XrayConfigDelete(cur.ID); err != nil {
			return err
		}
		newAvail, err := g.LocationAvailable(cur.NodeID, cur.Location.ID)
		if err != nil {
			return err
		}
		removed = oldAvail && !newAvail && peerHas
		if viaLost, err = exitLost(g, cur.NodeID, cur.Location.ID, oldAvail, newAvail); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()),
			audit.XrayConfigDelete{Config: cur.ID, Node: cur.NodeID, Tag: audit.XrayTagOf(cur.Tag)})
		return err
	})
	if err != nil {
		return nil, err
	}
	if removed || viaLost {
		return gen.DeleteXrayConfig200JSONResponse(gen.XrayConfigDeleted{LocationRemoved: removed, ResolverUsesLocation: viaLost}), nil
	}
	return gen.DeleteXrayConfig204Response{}, nil
}

// CopyXrayConfigs is POST /nodes/{id}/xray-configs:copy: the same location, priority and fragment on the other node, the tag with a suffix
// when taken there, each checked against that node's release.
func (s *Server) CopyXrayConfigs(ctx context.Context, req gen.CopyXrayConfigsRequestObject) (gen.CopyXrayConfigsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	from, to := req.Id, req.Body.ToNodeId
	if from == to {
		return nil, errValidation("to_node_id", "same_node")
	}
	ids := req.Body.Ids
	var out gen.XrayConfigList
	err = s.global(ctx, func(g store.GlobalTx) error {
		if err := s.queueLocationsChanged(g, p.AdminID); err != nil {
			return err
		}
		// Both rows, in id order, so two copies in opposite directions meet in one order.
		first, second := from, to
		if second.String() < first.String() {
			first, second = second, first
		}
		nodes := map[uuid.UUID]store.NodeRow{}
		for _, id := range []uuid.UUID{first, second} {
			n, err := lockedNode(g, id)
			if err != nil {
				return err
			}
			nodes[id] = n
		}
		if err := nodeWritable(nodes[to]); err != nil {
			return err
		}
		tbl, err := tableFor(nodes[to])
		if err != nil {
			return err
		}
		rows, bytes, err := g.XrayConfigCount(to)
		if err != nil {
			return err
		}
		if rows+len(ids) > maxNodeConfigs {
			return errXray(httpx.CodeXrayConfigLimit, "ids", "too_many")
		}
		seen := map[uuid.UUID]bool{}
		used := map[string]bool{}
		var made []madeConfig
		for i, id := range ids {
			if seen[id] {
				return errValidation("ids", "listed_twice")
			}
			seen[id] = true
			src, ok, err := g.XrayConfigGet(id)
			if err != nil {
				return err
			}
			if !ok || src.NodeID != from {
				return httpx.NotFound()
			}
			field := "ids/" + strconv.Itoa(i)
			chk, err := checkFragment(tbl, string(src.Fragment.Reveal()), src.AcceptedUnknown, false, field)
			if err != nil {
				return err
			}
			bytes += int64(chk.normal.Len())
			if bytes > maxNodeBytes {
				return errXray(httpx.CodeXrayConfigLimit, "ids", "too_large")
			}
			var lookErr error
			tag, ok := copyTag(src.Tag, func(t string) bool {
				if used[t] {
					return true
				}
				taken, err := g.XrayTagTaken(to, t, uuid.Nil)
				if err != nil {
					lookErr = err
				}
				return taken
			})
			if lookErr != nil {
				return lookErr
			}
			if !ok {
				return errXray(httpx.CodeTagTaken, field, "taken")
			}
			used[tag] = true
			cfg := store.XrayConfigIn{Node: to, Location: src.Location.ID, Tag: tag, Priority: src.Priority, Enabled: src.Enabled, Note: src.Note,
				Fragment: chk.normal, SchemaVersion: chk.release, AcceptedUnknown: chk.used}
			newID, err := g.XrayConfigInsert(cfg)
			if err != nil {
				return xrayWriteErr(err, field)
			}
			made = append(made, madeConfig{id: newID, in: cfg, from: src.ID})
		}
		for _, m := range made {
			c, ok, err := g.XrayConfigGet(m.id)
			if err != nil {
				return err
			}
			if !ok {
				return store.ErrConflict
			}
			ev := audit.XrayConfigCopy{Config: c.ID, From: m.from, Node: c.NodeID, Tag: audit.XrayTagOf(c.Tag), Unknown: auditPaths(c.AcceptedUnknown)}
			if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), ev); err != nil {
				return err
			}
		}
		out.Items, err = readNodeConfigsOf(g, to, made)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.CopyXrayConfigs201JSONResponse(out), nil
}

// ListXrayReleases is GET /xray/releases: the releases this build holds an allow-list for, and per node what it reports and which of its
// stored configs each release's allow-list refuses. It also says whether each node's Xray core runs (core, core_since): the node's last
// Heartbeat (its xray_down and nft_failed faults, kept in version_info) says so and says why (core_reason), the open alert of that reason only
// dates it, and nothing here probes the process.
func (s *Server) ListXrayReleases(ctx context.Context, _ gen.ListXrayReleasesRequestObject) (gen.ListXrayReleasesResponseObject, error) {
	releases := xrayschema.Releases()
	out := gen.XrayReleases{Releases: releases, Nodes: []gen.XrayNodeRelease{}}
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		nodes, err := g.NodesPage(uuid.Nil, 16)
		if err != nil {
			return err
		}
		// One read of the open xray_down and of the open nft_failed alerts for all nodes. They date a stopped core (core_since); the fact is the
		// fault in the last report, since an acknowledged alert is closed while the fault still holds (xraycore).
		down, err := g.OpenNodeAlertSince(store.HubAlertXrayDown)
		if err != nil {
			return err
		}
		guard, err := g.OpenNodeAlertSince(store.HubAlertNFTFailed)
		if err != nil {
			return err
		}
		now := s.now()
		for _, n := range nodes {
			info := parseXrayInfo(n.VersionInfo)
			f := xraycore.Facts{LastHeartbeat: n.LastHeartbeatAt, Installed: info.version, XrayDown: info.down, NFTFailed: info.guardOff}
			if at, ok := down[n.ID]; ok {
				f.DownSince = &at
			}
			if at, ok := guard[n.ID]; ok {
				f.GuardSince = &at
			}
			core, why, coreSince := xraycore.Of(now, f)
			row := gen.XrayNodeRelease{Core: gen.XrayNodeReleaseCore(core), CoreSince: coreSince, NodeId: n.ID, Name: n.Name, Status: gen.XrayNodeReleaseStatus(n.Status), Refused: []gen.XrayNodeRefused{},
				Installed: nonEmpty(info.version), Fetched: nonEmpty(info.fetched), UpgradeVersion: nonEmpty(info.upgradeVersion), UpgradeOk: info.upgradeOK}
			if why != "" {
				r := gen.XrayNodeReleaseCoreReason(why)
				row.CoreReason = &r
			}
			if len(info.failedIDs) > 0 {
				row.UpgradeFailedIds = &info.failedIDs
			}
			if n.Status != "revoked" {
				cfgs, err := g.XrayConfigsOfNode(n.ID)
				if err != nil {
					return err
				}
				for _, rel := range releases {
					tbl, err := xrayschema.For(rel)
					if err != nil {
						continue
					}
					var bad []uuid.UUID
					for _, c := range cfgs {
						if r := tbl.Check(c.Fragment.Reveal(), c.AcceptedUnknown); !r.OK() {
							bad = append(bad, c.ID)
						}
					}
					if len(bad) > 0 {
						row.Refused = append(row.Refused, gen.XrayNodeRefused{Release: rel, ConfigIds: bad})
					}
				}
			}
			out.Nodes = append(out.Nodes, row)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListXrayReleases200JSONResponse(out), nil
}

// ListLocations is GET /locations.
func (s *Server) ListLocations(ctx context.Context, _ gen.ListLocationsRequestObject) (gen.ListLocationsResponseObject, error) {
	out := gen.XrayLocationList{Items: []gen.XrayLocationRow{}}
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		locs, err := g.LocationsAll()
		if err != nil {
			return err
		}
		nodes, err := g.NodesPage(uuid.Nil, 16)
		if err != nil {
			return err
		}
		facts, err := g.LocationConfigFacts()
		if err != nil {
			return err
		}
		avail, err := g.LocationAvailAll()
		if err != nil {
			return err
		}
		pairs, err := g.PairsPage(uuid.Nil, 100)
		if err != nil {
			return err
		}
		uses, err := g.LocationProfileCounts()
		if err != nil {
			return err
		}
		exits, err := g.ResolverViaAll()
		if err != nil {
			return err
		}
		out.Items = locationRows(locs, nodes, facts, avail, pairs, uses, exits)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListLocations200JSONResponse(out), nil
}

type nodeLoc struct{ node, loc uuid.UUID }

// locationRows puts the facts together: per location and node, the counts, availability and the node's report; per pair, whether both
// of its nodes have the location. Health is the best of the enabled configs of the lowest priority number that the node reports healthy,
// as 6.4 has it for a location, and latency is that config's.
func locationRows(locs []store.AdminLocation, nodes []store.NodeRow, facts []store.LocationConfigFact, avail []store.LocationAvail, pairs []store.PairRow, uses map[uuid.UUID]int, exits []store.ResolverVia) []gen.XrayLocationRow {
	configs, enabled := map[nodeLoc]int{}, map[nodeLoc]int{}
	reported := map[nodeLoc]*store.LocationConfigFact{}
	healthyBest := map[nodeLoc]*store.LocationConfigFact{}
	lowest := map[nodeLoc]int{}
	// judged is where a node has said healthy or not about an enabled config. Without it health is unknown, not bad: an exit that was
	// just added, or one on a node that is offline, has no report, and the node's page says unknown for it too (T404-loc-3).
	judged := map[nodeLoc]bool{}
	for i := range facts {
		f := &facts[i]
		k := nodeLoc{f.Node, f.Location}
		configs[k]++
		if !f.Enabled {
			continue
		}
		enabled[k]++
		judged[k] = judged[k] || f.Healthy != nil
		if f.ReportedAt != nil && (reported[k] == nil || f.ReportedAt.After(*reported[k].ReportedAt)) {
			reported[k] = f
		}
		if p, ok := lowest[k]; !ok || f.Priority < p {
			lowest[k] = f.Priority
		}
	}
	// Priority is a rank: the configs of the lowest number that are healthy decide, then the best latency among them.
	for i := range facts {
		f := &facts[i]
		k := nodeLoc{f.Node, f.Location}
		if !f.Enabled || f.Healthy == nil || !*f.Healthy {
			continue
		}
		cur := healthyBest[k]
		switch {
		case cur == nil, f.Priority < cur.Priority:
			healthyBest[k] = f
		case f.Priority == cur.Priority && f.LatencyMS != nil && (cur.LatencyMS == nil || *f.LatencyMS < *cur.LatencyMS):
			healthyBest[k] = f
		}
	}
	through := map[nodeLoc]bool{}
	for _, v := range exits {
		through[nodeLoc{v.Node, v.Location}] = true
	}
	has := map[nodeLoc]bool{}
	for _, a := range avail {
		has[nodeLoc{a.Node, a.Location}] = true
	}
	shown := make([]store.NodeRow, 0, len(nodes))
	for _, n := range nodes {
		if n.Status != "revoked" {
			shown = append(shown, n)
		}
	}
	sort.SliceStable(shown, func(i, j int) bool { return shown[i].Slot < shown[j].Slot })
	rows := make([]gen.XrayLocationRow, 0, len(locs))
	for _, l := range locs {
		row := gen.XrayLocationRow{Location: locationView(l), Profiles: uses[l.ID], Nodes: []gen.XrayLocationNode{}, Pairs: []gen.XrayLocationPair{}}
		for _, n := range shown {
			k := nodeLoc{n.ID, l.ID}
			v := gen.XrayLocationNode{NodeId: n.ID, Configs: configs[k], EnabledConfigs: enabled[k], Available: has[k], PairPeerHas: peerHas(pairs, has, n.ID, l.ID), ResolverUsesLocation: through[k]}
			if r := reported[k]; r != nil {
				v.ReportedAt = timePtr(r.ReportedAt)
			}
			if judged[k] {
				healthy := healthyBest[k] != nil
				v.Healthy = &healthy
				if b := healthyBest[k]; b != nil && b.LatencyMS != nil {
					v.LatencyMs = b.LatencyMS
				}
			}
			row.Nodes = append(row.Nodes, v)
		}
		for _, p := range pairs {
			pv := gen.XrayLocationPair{PairId: p.ID, IsGlobal: p.IsGlobal}
			a, b := has[nodeLoc{p.Primary, l.ID}], has[nodeLoc{p.Fallback, l.ID}]
			pv.Shared = a && b
			switch {
			case a && !b:
				pv.MissingNodeId = &p.Fallback
			case b && !a:
				pv.MissingNodeId = &p.Primary
			}
			if len(row.Pairs) < 8 {
				row.Pairs = append(row.Pairs, pv)
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// peerHas says whether a node that shares a pair with this one has the location available (store.LocationPeerHas, for every node at once).
func peerHas(pairs []store.PairRow, has map[nodeLoc]bool, node, loc uuid.UUID) bool {
	for _, p := range pairs {
		switch node {
		case p.Primary:
			if has[nodeLoc{p.Fallback, loc}] {
				return true
			}
		case p.Fallback:
			if has[nodeLoc{p.Primary, loc}] {
				return true
			}
		}
	}
	return false
}

func proxyView(p store.ProxySettings) gen.ProxySettings {
	urls := append([]string{}, p.ProbeURLs...)
	return gen.ProxySettings{GrantWidth: gen.ProxySettingsGrantWidth(p.GrantWidth), ProbeUrls: urls}
}

// GetProxySettings is GET /settings/proxy.
func (s *Server) GetProxySettings(ctx context.Context, _ gen.GetProxySettingsRequestObject) (gen.GetProxySettingsResponseObject, error) {
	var out store.ProxySettings
	err := s.readGlobal(ctx, func(g store.GlobalTx) (err error) {
		out, err = g.ProxySettingsGet()
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetProxySettings200JSONResponse(proxyView(out)), nil
}

// PutProxySettings is PUT /settings/proxy. The same values change nothing and write nothing, so the NodeConfig the hub compares moves only
// for a real change.
func (s *Server) PutProxySettings(ctx context.Context, req gen.PutProxySettingsRequestObject) (gen.PutProxySettingsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := *req.Body
	width, ok := audit.ParseGrantWidth(string(b.GrantWidth))
	if !ok {
		return nil, errValidation("grant_width", "invalid")
	}
	if err := probeURLs(b.ProbeUrls); err != nil {
		return nil, err
	}
	want := store.ProxySettings{GrantWidth: string(width), ProbeURLs: b.ProbeUrls}
	var out store.ProxySettings
	err = s.global(ctx, func(g store.GlobalTx) error {
		cur, err := g.ProxySettingsLock()
		if err != nil {
			return err
		}
		out = cur
		if cur.GrantWidth == want.GrantWidth && sameStrings(cur.ProbeURLs, want.ProbeURLs) {
			return nil
		}
		if err := g.ProxySettingsSet(want); err != nil {
			return err
		}
		from, _ := audit.ParseGrantWidth(cur.GrantWidth)
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.ProxySettingsChange{FromWidth: from, ToWidth: width, ProbeURLs: len(want.ProbeURLs)}); err != nil {
			return err
		}
		out, err = g.ProxySettingsGet()
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.PutProxySettings200JSONResponse(proxyView(out)), nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
