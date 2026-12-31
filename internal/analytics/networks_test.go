package analytics

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

// fakeNetworks names two AS numbers, as the names file of the ASN database would.
type fakeNetworks map[uint32]string

func (f fakeNetworks) NetworkLookup(asn uint32) (string, bool) { s, ok := f[asn]; return s, ok }

// networkTop runs one network list over scripted rows and returns it.
func networkTop(t *testing.T, nets Networks, by By) Top {
	t.Helper()
	conn := scripted(func(r recorded) [][]any {
		switch {
		case strings.Contains(r.sql, "AS total"):
			return [][]any{{100}}
		case strings.Contains(r.sql, "AS k1"):
			return [][]any{{"13335", 60}, {"64512", 30}}
		}
		return nil
	})
	dir := newDir()
	r, err := New(Config{Conn: conn, Dir: dir, Adm: admission.NewAnalytics(admission.AnalyticsConfig{}), Networks: nets, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	top, err := r.Open(context.Background(), tenA, dir.access).Top(context.Background(), TopRequest{By: by, Sort: SortDesc, Limit: 10, Range: day()})
	if err != nil {
		t.Fatal(err)
	}
	return top
}

func TestNetworkListsCarryTheNameAsLabelAndTheNumberAsKey(t *testing.T) {
	for _, by := range []By{BySourceNetwork, ByDestNetwork} {
		top := networkTop(t, fakeNetworks{13335: "Cloudflare, Inc."}, by)
		if len(top.Items) != 2 {
			t.Fatalf("%s: %d items", by, len(top.Items))
		}
		// The key is what Refine sends back as source_asn or destination_asn, so a name must never replace it.
		if top.Items[0].Key != "13335" || top.Items[0].Label != "Cloudflare, Inc." || top.Items[0].Deleted {
			t.Errorf("%s: named item %+v", by, top.Items[0])
		}
		// A number the file lacks is a real network with no known organisation: no label, and not `deleted`.
		if top.Items[1].Key != "64512" || top.Items[1].Label != "" || top.Items[1].Deleted {
			t.Errorf("%s: unnamed item %+v", by, top.Items[1])
		}
	}
}

func TestNetworkListsWithNoNamesFileKeepTheirKeys(t *testing.T) {
	top := networkTop(t, nil, BySourceNetwork)
	if top.Items[0].Key != "13335" || top.Items[0].Label != "" || top.Items[0].Deleted {
		t.Errorf("no names: %+v", top.Items[0])
	}
}
