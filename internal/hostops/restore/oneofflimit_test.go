package restore

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The worker one-off of the rehearsal compiles the whole catalogue in a container with a hard limit. The live worker survives
// that compile because it has a Go soft limit under its container; the one-off needs the same, or the collector lets the heap
// double past the limit and the kernel kills it. The limit of the container is read from the script and the number of the live
// worker from the profile, so a change of either is seen here.
//
// Mutations: GOMEMLIMIT removed from the worker one-off; set at or above --memory; set under the live worker's of standard;
// --memory of the worker run lowered under it.
func TestTheWorkerOneOffHasASoftLimitUnderItsContainer(t *testing.T) {
	number := func(path, pattern string) int {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(pattern).FindStringSubmatch(string(b))
		if m == nil {
			t.Fatalf("%s: %q is not there", path, pattern)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The --memory line that stands before the worker's own env file is the worker's run.
	container := number("../../../scripts/host-rehearsal.sh", `--memory ([0-9]+)m [^\n]*--env-file "\$base/worker\.env"`)
	live := number("../../../deploy/compose/profiles/standard.env", `(?m)^GOMEMLIMIT_WORKER=([0-9]+)MiB`)
	soft := 0
	for _, line := range strings.Split(oneOffEnv("worker"), "\n") {
		if v, ok := strings.CutPrefix(line, "GOMEMLIMIT="); ok {
			n, err := strconv.Atoi(strings.TrimSuffix(v, "MiB"))
			if err != nil || !strings.HasSuffix(v, "MiB") {
				t.Fatalf("GOMEMLIMIT is not in MiB: %q", v)
			}
			soft = n
		}
	}
	if soft < live || soft >= container {
		t.Errorf("the worker one-off has GOMEMLIMIT %d MiB; want at least the %d of the live worker and under the %d of its container", soft, live, container)
	}
}
