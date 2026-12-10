package adminapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// The node bundle and trust routes of p6-ops 10.1.

// fetchableKinds are the kinds a node fetches (7.1). geoip and dnsroot are listed by the hub for every node (the active row), the other four only
// for a node that has a node_bundle_wants row, which POST /nodes/{id}/bundles:fetch writes.
func fetchableKinds() []string {
	return []string{"geoip", "dnsroot", "node", "xray", "unbound", "os_debs"}
}

func wantable(kind string) bool {
	return kind == "node" || kind == "xray" || kind == "unbound" || kind == "os_debs"
}

// bundleReport is one item of version_info.bundles, which the hub writes from Heartbeat.bundles (7.4, O5). The reader is as tolerant as the other
// readers of version_info: a value of another shape is a missing value and never an error of the page.
type bundleReport struct {
	Kind             string `json:"kind"`
	Version          int64  `json:"version"`
	State            string `json:"state"`
	Code             string `json:"code"`
	InstalledVersion int64  `json:"installed_version"`
}

type rootZoneReport struct {
	State     string `json:"state"`
	Serial    int64  `json:"serial"`
	ExpiresAt int64  `json:"expires_at"`
}

type nodeBundleInfo struct {
	Bundles        []bundleReport  `json:"bundles"`
	RootVersion    *int64          `json:"root_version"`
	RootZone       *rootZoneReport `json:"root_zone"`
	RebootRequired bool            `json:"reboot_required"`
	OSVersion      string          `json:"os_version"`
}

// enumWord lowers a proto enum name and drops its prefix, so both "READY" and "BUNDLE_REPORT_STATE_READY" read as "ready".
func enumWord(s, prefix string) string {
	return strings.TrimPrefix(strings.ToLower(s), prefix)
}

// The bounds of the response schema that the node's values are held to.
const (
	serialTop      = 1<<32 - 1    // RootZoneView.serial
	lastDateSecond = 253402300799 // 9999-12-31T23:59:59Z, the last second a date-time of the document can name
	wordBytes      = 64           // NodeBundleRow.fetch_code
)

// inSafeRange keeps a number the schema allows (0 to 2^53-1) and makes any other 0, which the page reads as not reported.
func inSafeRange(n int64) int64 {
	if n < 0 || n > maxSafeInt {
		return 0
	}
	return n
}

// isWord is the pattern ^[a-z][a-z0-9_.-]*$ of the schema, at most 64 bytes; the empty string is no word.
func isWord(s string) bool {
	if s == "" || len(s) > wordBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}

func parseNodeBundleInfo(raw []byte) nodeBundleInfo {
	var in nodeBundleInfo
	if json.Unmarshal(raw, &in) != nil {
		return nodeBundleInfo{}
	}
	if len(in.Bundles) > 8 {
		in.Bundles = in.Bundles[:8]
	}
	for i := range in.Bundles {
		b := &in.Bundles[i]
		b.Kind = enumWord(b.Kind, "kind_")
		b.State = enumWord(b.State, "bundle_report_state_")
		// What a node says is the node's: each value is held to the bound the response schema states, so a compromised node cannot put a
		// string or a number outside the document into the page (O13-r1-13). A value outside it is a missing one.
		if b.Code != "" && !isWord(b.Code) {
			b.Code = ""
		}
		b.Version = inSafeRange(b.Version)
		b.InstalledVersion = inSafeRange(b.InstalledVersion)
	}
	if in.RootVersion != nil && inSafeRange(*in.RootVersion) != *in.RootVersion {
		in.RootVersion = nil
	}
	if in.RootZone != nil {
		in.RootZone.State = enumWord(in.RootZone.State, "root_zone_state_")
		switch in.RootZone.State {
		case "none", "fresh", "stale_online", "stale_isolated":
		default:
			in.RootZone = nil
		}
	}
	if rz := in.RootZone; rz != nil {
		if rz.Serial < 0 || rz.Serial > serialTop {
			rz.Serial = 0
		}
		if rz.ExpiresAt < 0 || rz.ExpiresAt > lastDateSecond {
			rz.ExpiresAt = 0
		}
	}
	if len(in.OSVersion) > 64 || strings.ContainsFunc(in.OSVersion, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		in.OSVersion = ""
	}
	return in
}

// GetNodeBundles is GET /nodes/{id}/bundles: per fetchable kind what the hub lists for the node (wanted), what the node says it holds (fetched)
// and what runs (installed), with the node's root, root zone and OS state.
func (s *Server) GetNodeBundles(ctx context.Context, req gen.GetNodeBundlesRequestObject) (gen.GetNodeBundlesResponseObject, error) {
	out := gen.NodeBundlesView{Items: []gen.NodeBundleRow{}}
	err := s.opsRead(ctx, func(g opsTx) error {
		n, ok, err := g.NodeGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		info := parseNodeBundleInfo(n.VersionInfo)
		wants, err := g.NodeBundleWantsOf(req.Id)
		if err != nil {
			return err
		}
		for _, kind := range fetchableKinds() {
			row := gen.NodeBundleRow{Kind: gen.NodeBundleRowKind(kind)}
			var wanted int64
			if wantable(kind) {
				for _, w := range wants {
					if w.Kind == kind {
						wanted = w.Version
					}
				}
			} else {
				rows, err := g.BundlesOfKind(kind, 8)
				if err != nil {
					return err
				}
				if a, _ := activeOf(rows); a != nil {
					wanted = a.Version
				}
			}
			var rep *bundleReport
			for i := range info.Bundles {
				if info.Bundles[i].Kind == kind {
					rep = &info.Bundles[i]
				}
			}
			if wanted == 0 && rep == nil {
				continue
			}
			if wanted > 0 {
				row.Wanted = ptr(wanted)
				if b, err := g.BundleGet(kind, wanted); err == nil && b.Tag != "" {
					row.Tag = ptr(b.Tag)
				} else if err != nil && !isNotFound(err) {
					return err
				}
			}
			if rep != nil {
				if rep.State == "ready" && rep.Version > 0 {
					row.Fetched = ptr(rep.Version)
				}
				if rep.InstalledVersion > 0 {
					row.Installed = ptr(rep.InstalledVersion)
				}
				switch rep.State {
				case "fetching", "ready", "failed":
					st := gen.NodeBundleRowFetchState(rep.State)
					row.FetchState = &st
				}
				if rep.Code != "" {
					row.FetchCode = ptr(rep.Code)
				}
			}
			out.Items = append(out.Items, row)
		}
		out.RootVersion = info.RootVersion
		out.RebootRequired = info.RebootRequired
		if info.OSVersion != "" {
			out.OsVersion = ptr(info.OSVersion)
		}
		if rz := info.RootZone; rz != nil {
			v := gen.RootZoneView{State: gen.RootZoneViewState(rz.State)}
			if rz.Serial > 0 {
				v.Serial = ptr(rz.Serial)
			}
			if rz.ExpiresAt > 0 {
				v.ExpiresAt = ptr(time.Unix(rz.ExpiresAt, 0).UTC())
			}
			out.RootZone = &v
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetNodeBundles200JSONResponse(out), nil
}

// FetchNodeBundle is POST /nodes/{id}/bundles:fetch: the want the hub lists in wanted_bundles for this node. Only the four kinds a node fetches
// on a person's command, only a version that is staged or active, and only for an active node.
func (s *Server) FetchNodeBundle(ctx context.Context, req gen.FetchNodeBundleRequestObject) (gen.FetchNodeBundleResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	kind := string(req.Body.Kind)
	name, ok := audit.ParseBundleKind(kind)
	if !ok || !wantable(kind) {
		return nil, errRefused(httpx.CodeKindRefused)
	}
	err = s.ops(ctx, func(g opsTx) error {
		n, ok, err := g.NodeFormLock(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if n.Status != "active" {
			return errNodeState()
		}
		b, err := g.BundleGet(kind, req.Body.Version)
		if errors.Is(err, store.ErrNotFound) || (err == nil && b.State != "staged" && b.State != "active") {
			return errConflict(httpx.CodeBundleState)
		}
		if err != nil {
			return err
		}
		if err := g.NodeBundleWantSet(req.Id, kind, b.Version, p.AdminID); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeBundleFetch{Node: req.Id, Kind: name, Version: b.Version})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.FetchNodeBundle202Response{}, nil
}

// maxRootFile is the size the root.json reader accepts: the installer's own cap (nodeadmin) is 1 MiB, and a root is a few KiB.
const maxRootFile = 1 << 20

// GetTrust is GET /trust: the root the install command carries, with each grant's key ids (public, hex) and expiry, and per node the root
// version it reports. Key ids are shown here and never written to an audit row (3.2 item 7).
func (s *Server) GetTrust(ctx context.Context, _ gen.GetTrustRequestObject) (gen.GetTrustResponseObject, error) {
	if s.d.Trust == nil {
		return nil, httpx.Unavailable()
	}
	raw, err := s.d.Trust.ReadFile("root.json", maxRootFile)
	if err != nil {
		if errors.Is(err, bundleroot.ErrTooLarge) || errors.Is(err, bundleroot.ErrNotRegular) {
			return nil, httpx.Unavailable()
		}
		return nil, httpx.Unavailable()
	}
	root, err := trust.DecodeRoot(raw)
	if err != nil {
		return nil, httpx.Unavailable()
	}
	out := gen.TrustView{
		RootVersion: int64(root.GetVersion()), RootExpiresAt: time.Unix(root.GetExpiresAt(), 0).UTC(),
		Grants: []gen.TrustGrant{}, Nodes: []gen.TrustNode{},
	}
	for _, rg := range root.GetRoles() {
		role, ok := trustRole(rg.GetRole())
		if !ok {
			continue
		}
		ids := make([]string, 0, len(rg.GetKeyIds()))
		for _, id := range rg.GetKeyIds() {
			ids = append(ids, hex.EncodeToString(id))
		}
		out.Grants = append(out.Grants, gen.TrustGrant{Role: role, KeyIds: ids, Threshold: int(rg.GetThreshold()), ExpiresAt: time.Unix(rg.GetExpiresAt(), 0).UTC()})
	}
	err = s.opsRead(ctx, func(g opsTx) error {
		nodes, err := g.NodesPage(uuid.Nil, 16)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			out.Nodes = append(out.Nodes, gen.TrustNode{NodeId: n.ID, Name: n.Name, RootVersion: parseNodeBundleInfo(n.VersionInfo).RootVersion})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetTrust200JSONResponse(out), nil
}

func trustRole(r signv1.Role) (gen.TrustGrantRole, bool) {
	switch r {
	case signv1.Role_ROLE_POLICY:
		return gen.TrustGrantRolePolicy, true
	case signv1.Role_ROLE_CATALOG:
		return gen.TrustGrantRoleCatalog, true
	case signv1.Role_ROLE_BUNDLE:
		return gen.TrustGrantRoleBundle, true
	}
	return "", false
}
