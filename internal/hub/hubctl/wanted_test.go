package hubctl

import (
	"bytes"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The rows of the read become wanted_bundles kind for kind, a kind that is none of the six and a repeat are left out, and the chain is the
// builder's, whole. A change of either changes the hash, which is what makes the hub send the config again (4.4, L1).
func TestBuildCarriesWantedBundlesAndTheRootChain(t *testing.T) {
	r := configRead("hybrid")
	r.Wanted = []store.HubWanted{
		{Kind: "dnsroot", Version: 202611250000}, {Kind: "geoip", Version: 202611240000}, {Kind: "node", Version: 7},
		{Kind: "services", Version: 9}, {Kind: "node", Version: 8}, {Kind: "os_debs", Version: 0}, {Kind: "xray", Version: 5},
	}
	b := testBuilder()
	b.RootChain = [][]byte{[]byte("envelope-2"), []byte("envelope-3")}
	c, err := b.Build(r)
	if err != nil {
		t.Fatal(err)
	}
	want := []*hubv1.WantedBundle{
		{Kind: signv1.Kind_KIND_DNSROOT, Version: 202611250000}, {Kind: signv1.Kind_KIND_GEOIP, Version: 202611240000},
		{Kind: signv1.Kind_KIND_NODE, Version: 7}, {Kind: signv1.Kind_KIND_XRAY, Version: 5},
	}
	if len(c.WantedBundles) != len(want) {
		t.Fatalf("wanted %v", c.WantedBundles)
	}
	for i, w := range want {
		if c.WantedBundles[i].Kind != w.Kind || c.WantedBundles[i].Version != w.Version {
			t.Fatalf("wanted[%d] = %v, want %v", i, c.WantedBundles[i], w)
		}
	}
	if len(c.RootChain) != 2 || !bytes.Equal(c.RootChain[1], []byte("envelope-3")) {
		t.Fatalf("root chain %q", c.RootChain)
	}
	before := Hash(c)
	r.Wanted[2].Version = 9
	c2, err := b.Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, Hash(c2)) {
		t.Fatal("a new wanted version left the hash as it was: the node would never be told")
	}
	b.RootChain = b.RootChain[:1]
	c3, _ := b.Build(r)
	if bytes.Equal(Hash(c2), Hash(c3)) {
		t.Fatal("a shorter chain left the hash as it was")
	}
}

// A hub whose store reads more rows than the wire allows (or a chain over 16) never sends a message the node refuses: Build fails and the node
// keeps its last config, as for any other row the validator refuses.
func TestBuildRefusesAChainTheNodeWouldRefuse(t *testing.T) {
	b := testBuilder()
	for i := 0; i < 17; i++ {
		b.RootChain = append(b.RootChain, []byte{1})
	}
	if _, err := b.Build(configRead("hybrid")); err == nil {
		t.Fatal("a chain of 17 envelopes was built")
	}
}
