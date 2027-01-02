package hubctl

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/route"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ConfigBuilder turns the rows of one node into its NodeConfig (p4-nodes 4.4). It holds only the clock; D82 withdrew the proof key
// that used to ride in this message (SC 3.5).
type ConfigBuilder struct {
	Now func() time.Time
	// BlockRootEpoch is block_root_epoch of NodeConfig: 8 bytes of the HKDF of block_root_key (10.3), empty on a hub that has no such
	// key. A node drops every intermediate of another epoch at once, and with none it holds no block key at all.
	BlockRootEpoch []byte
	// SpoolPublicKey is the public half of the hub's spool_key, which the node seals its log and counter files to (P5 3.2 item 8). Empty sends none, and
	// the node then writes no sealed file and counts every window as lost.
	SpoolPublicKey []byte
	// RootChain is NodeConfig.root_chain (p6-ops 4.2 step 3): the marshalled envelopes of the newest root versions, read once from the trust
	// directory at the hub's start (a root install recreates the hub). Empty for a hub whose root was never rotated.
	RootChain [][]byte
	// PanelHost and AdminHost are CTRLZ_PANEL_HOST and CTRLZ_ADMIN_HOST without a port: the host a service answers on while the rows name none,
	// which is how a release install stands after `ctrlz install` (WebHosts).
	PanelHost, AdminHost string
}

// WebHosts are the names our own web hosts are on for one read, in lower case, each once. They are what a node answers truly for
// (NodeConfig.panel_hostnames) and what no block page intermediate may sign (10.3), and both ask here: a name the intermediate left open and
// the node did not require would be a page of ours that a stolen node can forge, and one the node required and the intermediate left open
// would make every node refuse its key.
//
// For the panel and for the admin it is the requested host and the one served now (the applied one, else the configured one). Beside each
// panel host goes its claim host, verify.<domain> (certcheck.ClaimHost): a sibling of the panel host, so under none of the other names. A value
// that is no hostname is left out, since the node's validator would refuse the whole config for it.
func (b *ConfigBuilder) WebHosts(r store.HubConfigRead) []string {
	var out []string
	add := func(h string) {
		if _, err := names.ParseUser(h); err == nil && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for _, h := range []string{strings.ToLower(r.PanelHost), nodeadmin.ServedHost(r.AppliedPanelHost, b.PanelHost)} {
		if h != "" {
			add(h)
			add(certcheck.ClaimHost(h))
		}
	}
	for _, h := range []string{strings.ToLower(r.AdminHost), nodeadmin.ServedHost(r.AppliedAdminHost, b.AdminHost)} {
		add(h)
	}
	return out
}

// MaxNodeConfig is the largest NodeConfig the hub sends (p4b-proxy 11). The 64 fragments of the database's own bound are 2 MiB, and
// the upstreams, rules and addresses are far below the rest, so a message over this is a defect somewhere and is not sent: the node
// keeps its last config and the hub says so.
const MaxNodeConfig = 3 << 20

// ErrConfigTooLarge is Build's refusal of a message over MaxNodeConfig.
var ErrConfigTooLarge = errors.New("hubctl: the node config is over 3 MiB")

func grantWidthOf(s string) hubv1.GrantWidth {
	switch s {
	case "prefix24":
		return hubv1.GrantWidth_GRANT_WIDTH_PREFIX24
	case "carrier":
		return hubv1.GrantWidth_GRANT_WIDTH_CARRIER
	}
	return hubv1.GrantWidth_GRANT_WIDTH_EXACT
}

func ipBytes(a netip.Addr) []byte {
	if !a.IsValid() {
		return nil
	}
	a = a.Unmap()
	return a.AsSlice()
}

func kindOf(s string) commonv1.UpstreamKind {
	switch s {
	case "udp":
		return commonv1.UpstreamKind_UPSTREAM_KIND_UDP
	case "doh":
		return commonv1.UpstreamKind_UPSTREAM_KIND_DOH
	case "dot":
		return commonv1.UpstreamKind_UPSTREAM_KIND_DOT
	case "doq":
		return commonv1.UpstreamKind_UPSTREAM_KIND_DOQ
	}
	return commonv1.UpstreamKind_UPSTREAM_KIND_UNSPECIFIED
}

func modeOf(s string) commonv1.ResolveMode {
	switch s {
	case "recursive":
		return commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE
	case "upstream":
		return commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM
	case "hybrid":
		return commonv1.ResolveMode_RESOLVE_MODE_HYBRID
	}
	return commonv1.ResolveMode_RESOLVE_MODE_UNSPECIFIED
}

// geositeTag is the tag of a geosite rule as a node reads it (p6-catalog 11.4). An admin types geosite:<slug>, and the hub writes geosite:svc-<wire> of
// the service the slug names, so a node never needs the slug table and a renamed slug cannot change what a rule matches. geosite:ir stays. A slug
// the catalogue does not hold (the check at save refuses one, so this is a row older than a catalogue that lost the slug) must match nothing: the tag is
// sent as it is, which a node answers no for, except where the text happens to be a service tag, whose number would then name another service; that one is
// made a tag no node can resolve.
func geositeTag(x store.HubRule) string {
	if x.ServiceWire != 0 {
		return route.ServiceTag(x.ServiceWire)
	}
	if _, isService := route.ParseServiceTag(x.Value); isService {
		return route.ServicePrefix + "unresolved"
	}
	return x.Value
}

// Zones are the live zones of a read (4.3).
func (b *ConfigBuilder) Zones(r store.HubConfigRead) []string {
	return hubtrust.LiveZones(store.HubZones{DNSZone: r.DNSZone, PrevDNSZone: r.PrevZone, TransitionUntil: r.PrevUntil}, b.Now())
}

// errNoProxyAddress is why a node's config is not built: its row has no proxy address.
var errNoProxyAddress = errors.New("hubctl: the node has no proxy address, so no config is built for it")

// Build makes the message with version 0 (the stream gives the version, L1) and checks it with the node's own validator,
// so the hub never sends what the node would refuse: a row the database allows and the validator does not (a rule that does
// not parse) keeps the node on its last config and is logged by the caller.
func (b *ConfigBuilder) Build(r store.HubConfigRead) (*hubv1.NodeConfig, error) {
	// Enrolment requires all four addresses, so only a row from before P4 has no proxy address. Giving it its DNS address instead
	// would put the proxy on 80 and 443 of the DNS address, which the node's firewall refuses (nft_failed): the config is not built,
	// and the log line of the caller says why. The row is repaired with the bind-address route of the admin.
	proxyBind, proxyAdv := r.ProxyBind, r.ProxyAdv
	if !proxyBind.IsValid() || !proxyAdv.IsValid() {
		return nil, errNoProxyAddress
	}
	c := &hubv1.NodeConfig{
		DnsBindIp: ipBytes(r.DNSBind), DnsAdvertisedIp: ipBytes(r.DNSAdv),
		ProxyBindIp: ipBytes(proxyBind), ProxyAdvertisedIp: ipBytes(proxyAdv),
		Zones: b.Zones(r), Mode: modeOf(r.ResolveMode),
	}
	// The FREE_IP pair is sent both or neither (SC 5.2b): a node with no third address opens no free listener, and the validator refuses
	// one half.
	if r.FreeBind.IsValid() && r.FreeAdv.IsValid() {
		c.FreeBindIp, c.FreeAdvertisedIp = ipBytes(r.FreeBind), ipBytes(r.FreeAdv)
	}
	c.PanelHostnames = b.WebHosts(r)
	groups := map[string]*hubv1.UpstreamGroup{}
	for _, u := range r.Upstreams { // ordered by group and position
		c.Upstreams = append(c.Upstreams, &hubv1.Upstream{
			Id: u.ID[:], Kind: kindOf(u.Kind), Address: u.Address, BootstrapIp: ipBytes(u.Bootstrap), TlsName: u.TLSName,
			TimeoutMs: uint32(u.TimeoutMS), HealthIntervalS: uint32(u.HealthSec), Trusted: u.Trusted, ViaLocation: uint32(u.ViaWire),
		})
		g := groups[u.Group]
		if g == nil {
			g = &hubv1.UpstreamGroup{Name: u.Group}
			groups[u.Group] = g
			c.Groups = append(c.Groups, g)
		}
		g.UpstreamIds = append(g.UpstreamIds, u.ID[:])
	}
	for _, x := range r.Rules {
		rule := &hubv1.ResolverRule{Order: uint32(x.Position), MatchType: x.MatchType, MatchValue: x.Value, Group: x.Group, FinalDefault: x.Final}
		if x.Final {
			// The table keeps a match_type on every row (NOT NULL), but route.ParseRule takes a final default only with no
			// condition, and a final default catches everything whatever its row says. Sent as stored, a catch-all row with
			// match_type 'domain' and no value would fail the validator and keep the node on its last config for good.
			rule.MatchType, rule.MatchValue = "", ""
		}
		if x.MatchType == "geosite" && !x.Final {
			rule.MatchValue = geositeTag(x)
		}
		c.Rules = append(c.Rules, rule)
	}
	// P4b (11): the width of a Grant, the probe list, the releases and the configs of the node's enabled rows. A disabled row is not in
	// r.Xray (the read takes the enabled ones), so the validator's "no disabled row on the wire" holds by construction.
	c.GrantWidth, c.ProbeUrls = grantWidthOf(r.GrantWidth), r.ProbeURLs
	c.XraySchemaVersion = r.XraySchemaVersion
	c.BlockRootEpoch = b.BlockRootEpoch
	for _, x := range r.Xray {
		c.XrayConfigs = append(c.XrayConfigs, &hubv1.XrayConfig{
			Id: x.ID[:], Location: uint32(x.LocationWire), Tag: x.Tag, Priority: uint32(x.Priority), Enabled: true,
			FragmentJson: x.Fragment.Reveal(), AcceptedUnknown: x.AcceptedUnknown,
		})
	}
	c.SpoolPublicKey = b.SpoolPublicKey
	c.RootChain = b.RootChain
	c.WantedBundles = wantedOf(r.Wanted)
	// The order to install (p7-admin-ops 10.3). The column only says "above zero", so a value the wire would refuse is sent as no target, as a
	// wanted version above the bound is left out of the list: one such row must not keep the node on its last config for good.
	if r.TargetVersion <= wire.MaxBundleVersion {
		c.NodeTargetVersion = r.TargetVersion
	}
	if err := wire.ValidateNodeConfig(c); err != nil {
		return nil, err
	}
	if proto.Size(c) > MaxNodeConfig {
		return nil, ErrConfigTooLarge
	}
	return c, nil
}

// wantedOf is wanted_bundles: a kind this build names, once, in the order the store gave. A kind that is none of the six the wire allows is
// left out here rather than refused by the validator, because a row the database allows (a later phase's kind) must not keep every node on its
// last config.
func wantedOf(in []store.HubWanted) []*hubv1.WantedBundle {
	var out []*hubv1.WantedBundle
	seen := map[signv1.Kind]bool{}
	for _, w := range in {
		k, ok := wantedKind(w.Kind)
		if !ok || seen[k] || w.Version == 0 || w.Version > wire.MaxBundleVersion {
			continue
		}
		seen[k] = true
		out = append(out, &hubv1.WantedBundle{Kind: k, Version: w.Version})
	}
	return out
}

func wantedKind(s string) (signv1.Kind, bool) {
	switch s {
	case "geoip":
		return signv1.Kind_KIND_GEOIP, true
	case "dnsroot":
		return signv1.Kind_KIND_DNSROOT, true
	case "node":
		return signv1.Kind_KIND_NODE, true
	case "xray":
		return signv1.Kind_KIND_XRAY, true
	case "unbound":
		return signv1.Kind_KIND_UNBOUND, true
	case "os_debs":
		return signv1.Kind_KIND_OS_DEBS, true
	}
	return 0, false
}

// Hash is the SHA-256 of the content, version aside: the hub sends again only when it changes (4.4, L1).
func Hash(c *hubv1.NodeConfig) []byte {
	v := c.Version
	c.Version = 0
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	c.Version = v
	sum := sha256.Sum256(b)
	return sum[:]
}

// NextVersion is the version of the next NodeConfig for a node: above what the node reported and above what the hub last sent
// it, and never below the clock in milliseconds, so neither a hub restart nor a panel clock stepped back leaves a node refusing
// (L1).
func NextVersion(reported, lastSent uint64, now time.Time) uint64 {
	return max(reported+1, lastSent+1, uint64(now.UnixMilli()))
}
