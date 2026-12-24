package hubingest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The lab of the server run (serverlab/lab.sh, P5 11.6) runs on the panel of the test servers, where no test reaches it. These tests
// run the script itself against a stand-in for the library of the server test kit (testdata/serverlab/lib.sh), so what it refuses,
// the order in which it limits and loads, what it judges and what it leaves behind are held by CI. What docker, nft and the kernel
// answer on the real panel only the server run shows.

// labRun is one call of the script against a fresh fake panel.
type labRun struct {
	dir  string // LAB_OUT and the fake panel live under it
	out  string // what the script printed
	call string // every command it sent, in order
}

// labStage makes the folders of a lab with a build in them, from the Compose file and the small profile of this tree, as the build
// mode would leave them.
func labStage(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	build := filepath.Join(dir, "state", "ingest-lab")
	if err := os.MkdirAll(filepath.Join(build, "compose", "clickhouse"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := []byte("the test binary")
	write := func(path string, b []byte) {
		if err := os.WriteFile(path, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(build, "hubingest.test"), bin)
	sum := sha256.Sum256(bin)
	write(filepath.Join(build, "built.env"), []byte("rev="+strings.Repeat("a", 40)+"\nsha256="+hex.EncodeToString(sum[:])+"\n"))
	for from, to := range map[string]string{
		"docker-compose.yml": "docker-compose.yml", "profiles/small.env": "small.env",
		"clickhouse/ctrlz.xml": "clickhouse/ctrlz.xml", "clickhouse/users.xml": "clickhouse/users.xml",
	} {
		b, err := os.ReadFile(filepath.Join(repoRootOf(t), "deploy", "compose", filepath.FromSlash(from)))
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(build, "compose", filepath.FromSlash(to)), b)
	}
	return dir
}

// bashPath is the bash beside the sh of the PATH: on Windows the first bash of the PATH may be the one of the Linux subsystem.
func bashPath(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("no sh on the PATH")
		}
		t.Fatal(err)
	}
	return filepath.Join(filepath.Dir(sh), "bash")
}

func runLab(t *testing.T, dir string, rate int, env []string, args ...string) labRun {
	t.Helper()
	sh := bashPath(t)
	root := repoRootOf(t)
	fake, err := os.MkdirTemp(dir, "fake")
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(fake, "output")
	name := "TestLoadHarnessSendsAGeneratedStreamThroughTheHubAndEveryRowIsInClickHouseOnce"
	printed := fmt.Sprintf(`=== RUN   %s
    load_test.go:1: LOAD rows=5000000 tenants=20 nodes=2 names=200000 mode=backlog send_s=50.0 drain_s=45.0 send_rows_per_s=100000 rows_per_s=%d rate_answers=0 counter_batches=100 counter_rows=725000 counted_s=46.0 go_sys_mib=400 split=true hub_rss_peak_mib=210
    load_test.go:2: STAGES stream=logs pieces=50 ahead=49 dropped=0 read_ms=1.0
    load_test.go:3: PARTS when=load table=dns_raw rows=5000000 bytes=100000000 bytes_per_row=20.0
--- PASS: %s (99.00s)
PASS
`, name, rate, name)
	if err := os.WriteFile(output, []byte(printed), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("the test binary"))
	lib := filepath.Join(root, "internal", "hub", "hubingest", "testdata", "serverlab", "lib.sh")
	cmd := exec.Command(sh, append([]string{filepath.ToSlash(filepath.Join(root, "internal", "hub", "hubingest", "serverlab", "lab.sh"))}, args...)...)
	cmd.Env = append(os.Environ(),
		"PATH="+filepath.Dir(sh)+string(os.PathListSeparator)+os.Getenv("PATH"),
		"LAB_LIB="+filepath.ToSlash(lib), "LAB_OUT="+filepath.ToSlash(filepath.Join(dir, "out")),
		"SRV_LOGDIR="+filepath.ToSlash(filepath.Join(dir, "logs")), "SRV_STATE="+filepath.ToSlash(filepath.Join(dir, "state")),
		"FAKE="+filepath.ToSlash(fake), "FAKE_OUTPUT="+filepath.ToSlash(output), "FAKE_SHA="+hex.EncodeToString(sum[:]),
		"LAB_IDLE_N=2", "LAB_IDLE_STEP=0", "LAB_SETTLE_STEP=0", "LAB_POLL_FAST=0.1", "LAB_POLL_STEP=0.1")
	cmd.Env = append(cmd.Env, env...)
	out, _ := cmd.CombinedOutput() // the verdict word is judged, and a failed run is what several cases are for
	calls, _ := os.ReadFile(filepath.Join(fake, "calls"))
	if unknown, err := os.ReadFile(filepath.Join(fake, "unknown")); err == nil {
		t.Errorf("the script sent commands the stand-in does not know:\n%s", unknown)
	}
	r := labRun{dir: dir, out: string(out), call: string(calls)}
	if _, err := os.Stat(filepath.Join(fake, "start")); err == nil {
		b, err := os.ReadFile(filepath.Join(fake, "start"))
		if err != nil {
			t.Fatal(err)
		}
		r.call += "\nSTARTLINE " + string(b)
	}
	return r
}

func (r labRun) want(t *testing.T, verdict string) {
	t.Helper()
	if !strings.Contains(r.out, "\n"+verdict) {
		t.Fatalf("want %s, the script said:\n%s", verdict, r.out)
	}
}

// inOrder reports whether the parts appear in s one after the other.
func inOrder(s string, parts ...string) bool {
	for _, p := range parts {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return true
}

// TestTheServerLabLimitsItsClickHouseBeforeTheLoadAndLeavesNothing runs preflight and then both rungs of the lab.
//
// Mutations: preflight writes to the panel; the test runs with 1 core, without its gate or outside its network; the gate is opened
// before the limits are on the containers; ch1 or ch2 gets the other's cores; the network is left behind; an evidence file is not
// covered by SHA256SUMS, or its hash is taken before it is written.
func TestTheServerLabLimitsItsClickHouseBeforeTheLoadAndLeavesNothing(t *testing.T) {
	dir := labStage(t)
	pre := runLab(t, dir, 0, nil, "preflight")
	pre.want(t, "LAB_PREFLIGHT_OK")
	for _, write := range []string{"network create", "docker rm", "docker update", "mkdir", "rm -rf"} {
		if strings.Contains(pre.call, write) {
			t.Errorf("preflight sent %q", write)
		}
	}
	for side, cpus := range map[string]string{"ch1": "1", "ch2": "2"} {
		run := runLab(t, dir, 125000, nil, "run", side)
		run.want(t, "LAB_RUN_OK")
		_, start, _ := strings.Cut(run.call, "STARTLINE ")
		for _, s := range []string{
			"CTRLZ_LOAD_ROWS=5000000 ", "CTRLZ_LOAD_BACKLOG=1 ", "CTRLZ_LOAD_SPLIT=1 ", "CTRLZ_CH_LAB_NETWORK=ctrlz-ch-test-net ", "CTRLZ_CH_LAB_GATE=/srv/fake/ingest-lab/go ",
			"GOMAXPROCS=2 ", "GOMEMLIMIT=540MiB ", "CPUQuota=200% ", "CPUWeight=10 ", "CH_MAX_SERVER_MEMORY_USAGE=2000000000 ", "CH_INGEST_MAX_MEMORY=209715200 ",
		} {
			if !strings.Contains(start, s) {
				t.Errorf("%s: the test was started without %q:\n%s", side, s, start)
			}
		}
		if !inOrder(run.call, "docker network create", "enable_ip_masquerade=false", "panel START",
			"docker update --memory 2176m --memory-swap 2176m --cpus "+cpus+" ", "touch /srv/fake/ingest-lab/go", "docker network rm") {
			t.Errorf("%s: network, start, limits, gate and removal are not in that order:\n%s", side, run.call)
		}
	}
	sums, err := os.ReadFile(filepath.Join(dir, "out", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "out", "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"run-ch1-5000000.txt", "run-ch2-5000000.txt", "poll-ch2-5000000.txt", "gate-run-ch2-", "gate-preflight-", "docker-baseline-"} {
		if !strings.Contains(string(sums), want) {
			t.Errorf("SHA256SUMS does not list %s:\n%s", want, sums)
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if !strings.Contains(string(sums), hex.EncodeToString(sum[:])) {
			t.Errorf("%s is not in SHA256SUMS with its hash", filepath.Base(f))
		}
	}
}

// TestTheServerLabRefusesAndStops holds the guards: what it must not start on, what it must stop for, and the rate it judges.
//
// Mutations: the clocksource is not judged; a slow node does not stop the run, or stops it and leaves the network; the rate of ch2
// is not compared with the target, or the rate of ch1 is.
func TestTheServerLabRefusesAndStops(t *testing.T) {
	dir := labStage(t)
	runLab(t, dir, 0, nil, "preflight").want(t, "LAB_PREFLIGHT_OK")

	clock := runLab(t, dir, 125000, []string{"FAKE_CLOCK=hpet"}, "run", "ch2")
	clock.want(t, "LAB_RUN_FAIL")
	if strings.Contains(clock.call, "network create") || strings.Contains(clock.call, "panel START") {
		t.Errorf("a panel on another clocksource was touched:\n%s", clock.call)
	}

	slow := runLab(t, dir, 125000, []string{"FAKE_SLOW=1"}, "run", "ch2")
	slow.want(t, "LAB_RUN_FAIL")
	if !strings.Contains(slow.out, "ABORT a node answers over TCP") || !inOrder(slow.call, "panel START", "pkill -x hubingest.test", "docker network rm") {
		t.Errorf("a slow node did not stop the run and clean up:\n%s\n%s", slow.out, slow.call)
	}

	low := runLab(t, dir, 99000, nil, "run", "ch2")
	low.want(t, "LAB_RUN_FAIL")
	if !strings.Contains(low.out, "BAD  RATE_BELOW_TARGET") {
		t.Errorf("99,000 rows a second passed ch2:\n%s", low.out)
	}
	runLab(t, dir, 99000, nil, "run", "ch1").want(t, "LAB_RUN_OK")
}

// readOutput is what a passing read run prints, with the figures a case sets.
func readOutput(yearP95, rareErrors, withStreams, refused, purges string) string {
	name := "TestReadersOverLoadedTables"
	b := "=== RUN   " + name + "\n"
	page := func(kind, span, p95, errs string) {
		b += "    read_load_test.go:1: LOAD pages kind=" + kind + " range=" + span + " pages=50 requests=450 errors=" + errs +
			" busy=0 turns=6 p50_ms=200.0 p95_ms=" + p95 + " max_ms=" + p95 + "\n"
	}
	page("statistics", "24h", "900.0", "0")
	page("statistics", "7d", "950.5", "0")
	page("statistics", "30d", "1900.0", "0")
	page("statistics", "12mo", yearP95, "0")
	page("log_newest", "7d", "9000.0", "0")
	page("log_substring", "7d", "1500.0", "0")
	page("log_rare", "7d", "400.0", rareErrors)
	b += "    read_streams_test.go:1: LOAD streams n=100 seconds=60 polls=3000 rows=500 skipped=" + refused +
		" tail_read_rows_max=9000 ch_cpu_percent=" + withStreams + " ch_idle_percent=8.0 p50_ms=3.0 p95_ms=9.0 max_ms=20.0\n"
	b += "    read_streams_test.go:1: LOAD streams n=200 seconds=60 polls=6000 rows=500 skipped=2000 tail_read_rows_max=9000 ch_cpu_percent=60.0 ch_idle_percent=8.0 p50_ms=3.0 p95_ms=9.0 max_ms=20.0\n"
	b += "    read_janitor_test.go:1: LOAD janitor purges=" + purges + " with_every_table=250 deletes=70 mask_rewrites=7 masked=1000 alerts=0 seconds=300.0\n"
	b += "    load_test.go:1: PARTS when=readers table=counts_5m rows=1000 bytes=9000 bytes_per_row=9.0\n"
	return b + "--- PASS: " + name + " (1500.00s)\nPASS\n"
}

// TestTheServerLabJudgesTheReads runs the read side of the lab: what it starts, and each target of 11.6 it holds the run to.
//
// Mutations: the read side starts the load harness, or without the full size; a p95 past its target, a failed page, streams that cost
// more than 15 percent of a core, streams mostly refused, or fewer purges pass; a side with no target of its own is judged; the
// evidence of the run is written over the drain's or left out of SHA256SUMS.
func TestTheServerLabJudgesTheReads(t *testing.T) {
	dir := labStage(t)
	runLab(t, dir, 0, nil, "preflight").want(t, "LAB_PREFLIGHT_OK")
	read := func(output string) labRun {
		path := filepath.Join(t.TempDir(), "read-output")
		if err := os.WriteFile(path, []byte(output), 0o644); err != nil {
			t.Fatal(err)
		}
		return runLab(t, dir, 0, []string{"FAKE_OUTPUT=" + filepath.ToSlash(path)}, "run", "read")
	}

	good := read(readOutput("2900.0", "0", "22.9", "10", "1000"))
	good.want(t, "LAB_RUN_OK")
	_, start, _ := strings.Cut(good.call, "STARTLINE ")
	for _, s := range []string{
		"CTRLZ_READ_FULL=1 ", "CTRLZ_CH_LAB_GATE=/srv/fake/ingest-lab/go ", "timeout 2580 ",
		"-test.run '^TestReadersOverLoadedTables$' ", "-test.timeout 42m",
	} {
		if !strings.Contains(start, s) {
			t.Errorf("the read run was started without %q:\n%s", s, start)
		}
	}
	if strings.Contains(start, "CTRLZ_LOAD_") || !strings.Contains(good.call, "--cpus 2 ") {
		t.Errorf("the read run is not the readers' with ClickHouse at 2 cores:\n%s", good.call)
	}
	if !strings.Contains(good.out, "table=counts_5m") {
		t.Errorf("the bytes a row are not in the evidence:\n%s", good.out)
	}
	sums, err := os.ReadFile(filepath.Join(dir, "out", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"run-read.txt", "poll-read.txt"} {
		if !strings.Contains(string(sums), f) {
			t.Errorf("SHA256SUMS does not list %s:\n%s", f, sums)
		}
	}

	for _, c := range []struct{ name, output, bad string }{
		{"a slow 12 months", readOutput("3000.1", "0", "22.9", "10", "1000"), "BAD  statistics 12mo"},
		{"a failed page", readOutput("2900.0", "1", "22.9", "10", "1000"), "BAD  log_rare 7d"},
		{"dear streams", readOutput("2900.0", "0", "23.1", "10", "1000"), "BAD  100 streams"},
		{"refused streams", readOutput("2900.0", "0", "9.0", "301", "1000"), "BAD  100 streams"},
		{"a short night", readOutput("2900.0", "0", "22.9", "10", "999"), "BAD  the janitor ran 1,000 purges"},
	} {
		r := read(c.output)
		r.want(t, "LAB_RUN_FAIL")
		if strings.Count(r.out, "  BAD  ") != 1 || !strings.Contains(r.out, c.bad) {
			t.Errorf("%s: want exactly %q to fail:\n%s", c.name, c.bad, r.out)
		}
	}
}
