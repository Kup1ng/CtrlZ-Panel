package preview

import (
	"context"
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

// parseNorm reads a name back from the form of `qname_norm`: the labels of names.Name.String() without the final dot, in which a
// byte outside [a-z0-9_-] is `\DDD` and a dot inside a label is `\.` (5.4). names.FromString reads no escape, so the preview has its
// own reader; it accepts nothing the writer does not make, and refuses a name the wire form cannot hold.
func parseNorm(s string) (names.Name, bool) {
	if s == "" || s == "." {
		return names.Root(), true
	}
	var wire []byte
	var label []byte
	flush := func() bool {
		if len(label) == 0 || len(label) > names.MaxLabel {
			return false
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
		label = label[:0]
		return true
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '.':
			if !flush() {
				return names.Name{}, false
			}
		case c == '\\':
			if i+1 < len(s) && s[i+1] == '.' {
				label = append(label, '.')
				i++
				continue
			}
			if i+3 >= len(s) {
				return names.Name{}, false
			}
			d1, d2, d3 := s[i+1], s[i+2], s[i+3]
			if d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9' || d3 < '0' || d3 > '9' {
				return names.Name{}, false
			}
			v := int(d1-'0')*100 + int(d2-'0')*10 + int(d3-'0')
			if v > 255 {
				return names.Name{}, false
			}
			label = append(label, byte(v))
			i += 3
		default:
			label = append(label, c)
		}
	}
	if !flush() {
		return names.Name{}, false
	}
	wire = append(wire, 0)
	n, err := names.FromCanonicalWire(wire)
	if err != nil {
		return names.Name{}, false
	}
	return n, true
}

// groupAnswer is the true answer a group is judged against (9.2 step 4): the chain the log kept, and one address, a placeholder
// whose country is the group's `answer_country`. It stands in for the node's resolver and its geo database, so the same evaluator
// that runs on a node runs here (R45).
type groupAnswer struct {
	chain   []names.Name // the qname first, then the CNAME targets the log kept
	country [2]byte
}

// The placeholder addresses of the answer a group is judged against are documentation ranges that no table, rule or country holds.
// They are functions and not variables (no package-level state), and their bytes are written out so no address is taken apart by
// hand: the one place that turns an address into bytes is the evaluator's own.
func placeholderV4() netip.Addr { return netip.MustParseAddr("192.0.2.1") }
func placeholderV6() netip.Addr { return netip.MustParseAddr("2001:db8::1") }

func placeholderV4Data() []byte { return []byte{192, 0, 2, 1} }
func placeholderV6Data() []byte {
	return []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
}

// Lookup implements policy.Resolver. The qname gets its chain and a placeholder record of the type asked; any other name (the host a
// Redirect names) gets itself and the same placeholder.
func (g *groupAnswer) Lookup(_ context.Context, n names.Name, qtype uint16, _ policy.ResolveParams) (*policy.TrueAnswer, error) {
	chain := []names.Name{n}
	if len(g.chain) > 0 && n.Equal(&g.chain[0]) {
		chain = g.chain
	}
	last := chain[len(chain)-1]
	ans := &policy.TrueAnswer{RCode: policy.RCodeNoError, Chain: chain}
	switch qtype {
	case policy.TypeA:
		ans.Answer = []policy.RR{{Name: last, Type: policy.TypeA, Class: policy.ClassIN, TTL: 60, Data: placeholderV4Data()}}
	case policy.TypeAAAA:
		ans.Answer = []policy.RR{{Name: last, Type: policy.TypeAAAA, Class: policy.ClassIN, TTL: 60, Data: placeholderV6Data()}}
	}
	return ans, nil
}

// Country implements policy.GeoView: the group's country for the placeholder, unknown for any other address. ASN is unknown, so a rule
// by destination ASN matches nothing, which the item then says with `approximate`.
func (g *groupAnswer) Country(a netip.Addr) [2]byte {
	if a == placeholderV4() || a == placeholderV6() {
		return g.country
	}
	return [2]byte{}
}

// ASN implements policy.GeoView.
func (g *groupAnswer) ASN(netip.Addr) uint32 { return 0 }

// allLocations is the pair bitmap of an Endpoint that has every location, and allHealthy the view in which every location works.
// The preview asks what a mode changes, not what a node can reach today, so a Redirect to a location stays a Redirect in both runs and
// its change is seen; a node that lacked the location would show Bypass in both. A function, so each job makes its own bitmap.
func allLocations() []uint64 {
	bm := make([]uint64, 1024)
	for i := range bm {
		bm[i] = ^uint64(0)
	}
	return bm
}

type allHealthy struct{}

func (allHealthy) Healthy(uint16) bool { return true }
func (allHealthy) Auto(c []uint16) (uint16, bool) {
	if len(c) == 0 {
		return 0, false
	}
	return c[0], true
}

// selfAddrs gives the answer a proxy address, so a Redirect to a location can be made; the address is never sent anywhere.
func selfAddrs() policy.SelfAddrs {
	return policy.SelfAddrs{DNSIP: netip.MustParseAddr("192.0.2.53"), ProxyIP: netip.MustParseAddr("192.0.2.54")}
}

// outcome is what one run of the evaluator decided, in the words of the page.
type outcome struct {
	Action string `json:"action"`
	Stage  string `json:"stage"`
	Target string `json:"target,omitempty"`

	location uint16
	approx   bool
	decided  bool // a rule, geo or service decided
}

func actionName(a blob.Action) string {
	switch a {
	case blob.ActBlock:
		return "block"
	case blob.ActRedirect:
		return "redirect"
	}
	return "bypass"
}

func targetName(k blob.TargetKind) string {
	switch k {
	case blob.TargetLocation:
		return "location"
	case blob.TargetAuto:
		return "auto"
	case blob.TargetRandom:
		return "random"
	case blob.TargetIP:
		return "ip"
	case blob.TargetHost:
		return "host"
	}
	return ""
}

// outcomeOf reads a Final. A decision is approximate when the destination country or a CNAME hop decided it: the log keeps one
// country and the first eight names of the chain for a group, not the answer each query had (9.2 step 5).
func outcomeOf(f policy.Final) outcome {
	o := outcome{Action: actionName(f.Action), Stage: f.Stage.String(), Target: targetName(f.Target), location: f.Location}
	o.approx = f.Stage == policy.StageGeo || f.Flags&policy.FlagViaCNAME != 0
	o.decided = f.Stage == policy.StageRule || f.Stage == policy.StageGeo || f.Stage == policy.StageService
	return o
}

// differs is the change of 9.2 step 4: another action or another target. The stage and the logged action are not compared: a name
// that a filter blocked in one run and a rule blocks in the other is no change to the person.
func differs(a, b outcome) bool {
	return a.Action != b.Action || a.Target != b.Target || a.location != b.location
}
