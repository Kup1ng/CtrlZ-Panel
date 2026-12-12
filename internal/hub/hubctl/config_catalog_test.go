package hubctl

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/route"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func geoRuleValue(t *testing.T, r store.HubConfigRead, order uint32) string {
	t.Helper()
	c, err := testBuilder().Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.ValidateNodeConfig(c); err != nil {
		t.Fatalf("the node's validator refuses the config: %v", err)
	}
	for _, x := range c.Rules {
		if x.Order == order {
			if _, err := route.ParseRule(x.Order, x.MatchType, x.MatchValue, x.Group, x.FinalDefault); err != nil {
				t.Fatalf("the node's parser refuses rule %d: %v", order, err)
			}
			return x.MatchValue
		}
	}
	t.Fatalf("no rule %d", order)
	return ""
}

// p6-catalog 11.4: a geosite rule that names a catalogue service is written as the service's tag, by wire id, so a node needs no slug table.
func TestAGeositeRuleOfAServiceIsWrittenAsItsWireTag(t *testing.T) {
	r := configRead("hybrid")
	r.Rules[2].Value, r.Rules[2].ServiceWire = "geosite:netflix", 4242
	if got := geoRuleValue(t, r, 3); got != route.ServiceTag(4242) {
		t.Fatalf("rule value %q, want %q", got, route.ServiceTag(4242))
	}
}

// geosite:ir is the Iranian list, not a service: it reaches the node as the admin typed it.
func TestAGeositeRuleOfNoServiceIsSentAsTyped(t *testing.T) {
	if got := geoRuleValue(t, configRead("hybrid"), 3); got != "geosite:ir" {
		t.Fatalf("rule value %q, want geosite:ir", got)
	}
}

// An admin who types the node's own service syntax names a number, which would pick whatever service holds it. With no service of that slug the rule must
// match nothing, so the hub sends a tag no node resolves; and the node still accepts the config.
func TestATypedServiceTagWithNoServiceNeverNamesAnotherService(t *testing.T) {
	r := configRead("hybrid")
	r.Rules[2].Value = route.ServiceTag(7)
	got := geoRuleValue(t, r, 3)
	if got == route.ServiceTag(7) {
		t.Fatalf("a typed service tag reached the node as %q", got)
	}
}

// A final row never carries a rule value, so a service wire on it changes nothing.
func TestTheFinalRowKeepsNoValueWhateverItsService(t *testing.T) {
	r := configRead("hybrid")
	r.Rules[5].ServiceWire = 9
	if got := geoRuleValue(t, r, 9); got != "" {
		t.Fatalf("final row value %q", got)
	}
}
