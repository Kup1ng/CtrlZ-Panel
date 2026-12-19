package hubfail_test

import (
	"net/netip"
	"testing"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
)

// I8-r1-1: the prober's proxy part (p4b-proxy 9.2) reads its address from the Targets of the loop, so the fill of ProxyAddr from the
// membership entry is the one place a filtered PROXY_IP can stop being probed without any other test noticing. A node with a
// proxy_ip is probed at it, a node without one is not (invalid address), and a revoked node (empty SPKI) is not probed for it, since an
// alert about a proxy that is not served would never end.
func TestTargetsCarryProxyIPOfEachNodeThatHasOneAndNotOfARevokedOne(t *testing.T) {
	w := newWorld(t)
	pt := membership()
	pt.Nodes[1].ProxyIp = nil // nodeB advertises none
	revoked := node(3)
	revoked.SpkiSha256 = nil
	pt.Nodes = append(pt.Nodes, revoked)
	w.view.Apply(&policyv1.ConfigEntry{Seq: 2, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, CreatedAt: w.clk.Now().Unix(), PairTable: pt})
	w.tick()

	got := map[byte]netip.Addr{}
	for _, tg := range w.loop.Targets() {
		got[tg.ID[0]] = tg.ProxyAddr
	}
	if len(got) != 3 {
		t.Fatalf("targets %v, want the three nodes of the membership", got)
	}
	if want := netip.MustParseAddr("93.184.216.1"); got[nodeA] != want {
		t.Fatalf("node A probed at %v, want its proxy_ip %v", got[nodeA], want)
	}
	if got[nodeB].IsValid() {
		t.Fatalf("node B has no proxy_ip and is probed at %v", got[nodeB])
	}
	if got[3].IsValid() {
		t.Fatalf("a revoked node is probed for its proxy at %v", got[3])
	}
}
