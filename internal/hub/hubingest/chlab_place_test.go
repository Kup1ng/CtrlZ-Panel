package hubingest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// Where the lab's ClickHouse runs and when its load may start, for the server run of 11.6 (serverlab/): the scratch server gets a
// Docker network of its own there, and its limits are put on the running container, so the test must not load it before they are read
// back. CI sets neither variable and the lab behaves as before.
const (
	// envLabNetwork names a Docker network that exists already; the container joins it in place of the default bridge.
	envLabNetwork = "CTRLZ_CH_LAB_NETWORK"
	// envLabGate is a file the lab waits for after the server answers and before the first statement of the load.
	envLabGate  = "CTRLZ_CH_LAB_GATE"
	labGateWait = 5 * time.Minute
)

// labNoMasquerade is the option of the lab's own network: without it a container there has no way out to the internet, and the
// published loopback port still reaches it. serverlab/lab.sh creates its network with the same words.
const labNoMasquerade = "com.docker.network.bridge.enable_ip_masquerade=false"

// networkName is the shape a network name must have to become an argument of docker run: a word that is no flag and no image.
var networkName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// labNetworkFlags is the flags of docker run for the network the environment names; none when it names none.
func labNetworkFlags(name string) ([]string, error) {
	if name == "" {
		return nil, nil
	}
	if !networkName.MatchString(name) {
		return nil, fmt.Errorf("%s is not the name of a Docker network", envLabNetwork)
	}
	return []string{"--network", name}, nil
}

// awaitGate returns once the file path exists. An empty path is no gate. A gate that never opens fails the run, because a load that
// started without it would be measured under limits nobody set.
func awaitGate(path string, wait, step time.Duration) error {
	if path == "" {
		return nil
	}
	deadline := time.Now().Add(wait)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: the gate file did not appear in %s", envLabGate, wait)
		}
		time.Sleep(step)
	}
}

// TestTheLabTakesItsNetworkAndItsGateFromTheEnvironment is container-free. Mutations: the network is not passed to docker run, a
// name that would read as a flag is passed on, or the gate is not waited for (the load starts before the limits are on the container).
func TestTheLabTakesItsNetworkAndItsGateFromTheEnvironment(t *testing.T) {
	if f, err := labNetworkFlags(""); err != nil || len(f) != 0 {
		t.Errorf("no network named: %q, %v", f, err)
	}
	if f, err := labNetworkFlags("ctrlz-ch-test-net"); err != nil || !slices.Equal(f, []string{"--network", "ctrlz-ch-test-net"}) {
		t.Errorf("a network named: %q, %v", f, err)
	}
	for _, bad := range []string{"--privileged", "-v", "a b", "host;rm", "x/y"} {
		if f, err := labNetworkFlags(bad); err == nil {
			t.Errorf("%q was accepted: %q", bad, f)
		}
	}
	if err := awaitGate("", time.Nanosecond, time.Millisecond); err != nil {
		t.Errorf("no gate named: %v", err)
	}
	gate := filepath.Join(t.TempDir(), "go")
	if err := awaitGate(gate, 20*time.Millisecond, time.Millisecond); err == nil {
		t.Error("a gate that never opens did not fail")
	}
	opened := make(chan error, 1)
	go func() { opened <- awaitGate(gate, time.Minute, time.Millisecond) }()
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-opened; err != nil {
		t.Errorf("the open gate: %v", err)
	}
}

// TestTheLabReachesItsClickHouseOnANetworkOfItsOwnWithNoWayOut runs on GitHub: only Docker decides whether the published loopback
// port of a container on a bridge without masquerade is reachable, which is what the server run depends on.
//
// Mutations: the lab ignores the network it was given (the container is on the default bridge), or the network the script makes
// cuts the published port off (the migrations never reach the server).
func TestTheLabReachesItsClickHouseOnANetworkOfItsOwnWithNoWayOut(t *testing.T) {
	if testing.Short() {
		t.Skip("-short: container tests skipped")
	}
	name := fmt.Sprintf("ctrlz-ch-test-net-%016x", rand.Uint64())
	if out, err := deploy.Docker(context.Background(), "network", "create", "-o", labNoMasquerade, name).CombinedOutput(); err != nil {
		t.Fatalf("docker network create: %v\n%s", err, out)
	}
	// Registered before the lab's own cleanup, so it runs after it: a network with a container on it cannot be removed.
	t.Cleanup(func() {
		if out, err := deploy.Docker(context.Background(), "network", "rm", name).CombinedOutput(); err != nil {
			t.Errorf("docker network rm: %v\n%s", err, out)
		}
	})
	t.Setenv(envLabNetwork, name)
	lab := startCHLab(t)
	out, err := deploy.Docker(context.Background(), "inspect", "--format", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", lab.name).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, []string{name}) {
		t.Errorf("the lab's container is on %q, not on its own network alone", got)
	}
	if n := lab.count(lab.reader(), "SELECT toUInt64(7)"); n != 7 {
		t.Errorf("a statement through the published port answered %d", n)
	}
}
