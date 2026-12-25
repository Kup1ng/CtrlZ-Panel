package hostops

import (
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"sort"
	"testing"
)

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0A00000A:D2F0 0B00000A:01BB 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
`
const procUDP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:007B 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4 2 0000000000000000 0
  11: 0100007F:E6D9 0100007F:0035 01 00000000:00000000 00:00000000 00000000     0        0 5 2 0000000000000000 0
`

func TestParseListeningReadsListenAndBoundOnly(t *testing.T) {
	if got := ParseListening(procTCP, true); !reflect.DeepEqual(got, []int{443, 9000}) {
		t.Fatalf("tcp %v", got)
	}
	if got := ParseListening(procUDP, false); !reflect.DeepEqual(got, []int{123}) {
		t.Fatalf("udp %v", got)
	}
	if ParseListening("garbage\nx y z", true) != nil {
		t.Fatal("garbage gave ports")
	}
}

func TestMemAndPackages(t *testing.T) {
	if ParseMemTotalKiB("MemTotal:        8123456 kB\nMemFree: 1 kB\n") != 8123456 || ParseMemTotalKiB("nothing") != 0 {
		t.Fatal("meminfo")
	}
	out := "docker.io install ok installed\nrunc deinstall ok config-files\nbash install ok installed\ncontainerd install ok installed\n"
	got := InstalledPackages(out, []string{"docker.io", "podman-docker", "containerd", "runc"})
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"containerd", "docker.io"}) {
		t.Fatalf("%v", got)
	}
}

func TestUsedSubnetsFindsAnOverlapOnAForeignInterfaceOnly(t *testing.T) {
	rs := []NetRoute{
		{Prefix: netip.MustParsePrefix("10.213.0.0/16"), Dev: "eth1"},
		{Prefix: netip.MustParsePrefix("10.213.78.0/24"), Dev: "br-cz-app"}, // our own bridge from an earlier run
		{Default: true, Dev: "eth0"},
		{Prefix: netip.MustParsePrefix("192.168.0.0/24"), Dev: "eth1"},
	}
	got := UsedSubnets(rs)
	if !reflect.DeepEqual(got, []string{"10.213.77.0/24", "10.213.78.0/24"}) {
		t.Fatalf("%v", got)
	}
}

// TestComposeSubnetsAreTheFileSubnets holds the list to docker-compose.yml, so a new fixed subnet cannot be left out of the refusal.
func TestComposeSubnetsAreTheFileSubnets(t *testing.T) {
	b, err := os.ReadFile("../../deploy/compose/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var in []string
	for _, m := range regexp.MustCompile(`(?m)^\s*- subnet: (\S+)`).FindAllStringSubmatch(string(b), -1) {
		in = append(in, m[1])
	}
	var have []string
	for _, p := range ComposeSubnets() {
		have = append(have, p.String())
	}
	sort.Strings(in)
	sort.Strings(have)
	if !reflect.DeepEqual(in, have) {
		t.Fatalf("compose has %v, ComposeSubnets %v", in, have)
	}
}

func TestDaemonJSONIsValidAndKeepsLiveRestore(t *testing.T) {
	var v struct {
		LiveRestore bool              `json:"live-restore"`
		Driver      string            `json:"log-driver"`
		Opts        map[string]string `json:"log-opts"`
	}
	if err := json.Unmarshal(DaemonJSON(), &v); err != nil || !v.LiveRestore || v.Driver != "json-file" || v.Opts["max-size"] != "10m" || v.Opts["max-file"] != "3" {
		t.Fatalf("%+v %v", v, err)
	}
}
