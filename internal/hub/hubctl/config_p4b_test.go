package hubctl

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func xrayRow(n int, size int) store.NodeConfigRow {
	frag := `{"protocol":"vless","pad":"` + strings.Repeat("x", size-30) + `"}`
	return store.NodeConfigRow{ID: uuid.UUID{15: byte(n + 1)}, LocationID: uuid.New(), LocationWire: 4 + n%3, Tag: "exit-" + string(rune('a'+n%26)), Priority: n % 5,
		Fragment: []byte(frag), SchemaVersion: "v26.11.9", AcceptedUnknown: []string{}}
}

func TestNodeConfigCarriesWhatP4bAdds(t *testing.T) {
	r := configRead("hybrid")
	r.GrantWidth, r.ProbeURLs = "prefix24", []string{"http://www.gstatic.com/generate_204"}
	r.XraySchemaVersion, r.XrayFetchVersion = "v26.11.9", "v26.12.1"
	r.Xray = []store.NodeConfigRow{xrayRow(0, 400), xrayRow(1, 400)}
	r.Xray[1].AcceptedUnknown = []string{"outbounds[0].settings.extra"}
	b := testBuilder()
	b.BlockRootEpoch = []byte{1, 2, 3, 4, 5, 6, 7, 8}
	c, err := b.Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if c.GrantWidth != hubv1.GrantWidth_GRANT_WIDTH_PREFIX24 || len(c.ProbeUrls) != 1 || c.XraySchemaVersion != "v26.11.9" || c.XrayFetchVersion != "v26.12.1" ||
		!bytes.Equal(c.BlockRootEpoch, b.BlockRootEpoch) {
		t.Fatalf("scalars: %+v", c)
	}
	if len(c.XrayConfigs) != 2 || !c.XrayConfigs[0].Enabled || c.XrayConfigs[0].Location != 4 || c.XrayConfigs[0].Tag != "exit-a" || len(c.XrayConfigs[1].AcceptedUnknown) != 1 {
		t.Fatalf("configs: %+v", c.XrayConfigs)
	}
	// A fragment that changes is a config that changes: the hub sends again.
	h1 := Hash(c)
	r.Xray[0].Fragment = append([]byte(nil), r.Xray[0].Fragment...)
	r.Xray[0].Fragment[len(r.Xray[0].Fragment)-5] = 'y'
	c2, err := b.Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(h1, Hash(c2)) {
		t.Fatal("a changed fragment left the hash alone")
	}
	// The width unspecified is exact, and a hub with no block_root_key sends no epoch.
	r.GrantWidth, r.Xray = "", nil
	c3, err := testBuilder().Build(r)
	if err != nil || c3.GrantWidth != hubv1.GrantWidth_GRANT_WIDTH_EXACT || len(c3.BlockRootEpoch) != 0 || len(c3.XrayConfigs) != 0 {
		t.Fatalf("defaults: %v %+v", err, c3)
	}
}

// The database holds 64 configs of 32 KiB, which is 2 MiB of fragments exactly: with the rest of the message that is the largest a node
// is ever sent, and it stays under 3 MiB.
func TestTheLargestLegalNodeConfigIsUnderThreeMiB(t *testing.T) {
	r := configRead("hybrid")
	for i := 0; i < 64; i++ {
		r.Xray = append(r.Xray, xrayRow(i, 32<<10))
		r.Xray[i].Tag = "t-" + strings.Repeat("a", 3) + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	c, err := testBuilder().Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if n := proto.Size(c); n < 2<<20 || n > MaxNodeConfig {
		t.Fatalf("the largest NodeConfig is %d bytes, want 2 to 3 MiB", n)
	}
}

func TestAMessageOverThreeMiBIsNotSent(t *testing.T) {
	r := configRead("hybrid")
	for i := 0; i < 64; i++ {
		r.Xray = append(r.Xray, xrayRow(i, 32<<10))
		r.Xray[i].Tag = "t-" + strings.Repeat("a", 3) + string(rune('a'+i/26)) + string(rune('a'+i%26))
	}
	// A defect elsewhere (a resolver rule table that grew without a bound) that takes the message over the line.
	for i := 0; i < 8; i++ {
		r.Upstreams = append(r.Upstreams, store.HubUpstream{ID: uuid.New(), Group: "ir", Position: 9 + i, Kind: "udp", Address: strings.Repeat("a", 200<<10) + ":53", TimeoutMS: 2000, HealthSec: 30})
	}
	if _, err := testBuilder().Build(r); !errors.Is(err, ErrConfigTooLarge) {
		t.Fatalf("a message over 3 MiB: %v", err)
	}
}
