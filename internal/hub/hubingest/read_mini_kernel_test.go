package hubingest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// The kernel's count of the mini lab's server, read from the runner. It is not read through docker exec: a process started in the
// judged container adds to the memory the server counts and to the growth it forecasts from, and once a second misses the rise that
// ends in a refusal.
//
// How to read a refusal. The RSS its message prints is not a measure. Every 50 ms the MemoryWorker of v26.8.46.6 reads
// anon + sock + kernel - slab_reclaimable of the cgroup and publishes that plus a forecast of the next tick:
// min(growth since the last one, that sum - what it tracked), never over the limit. Only readings from before the refusal tell the two
// apart. The refused statement frees its memory at once, and a server that keeps no freed pages then shows a low anon and no dirty
// pages whatever the cause was, so a later reading says nothing about the forecast. Before the refusal:
//   - the judged sum reaches the printed RSS: the memory was really held;
//   - it stays well under, and its growth within 50 ms covers the gap: the forecast (memory_worker_rss_speculative_reserve_ratio);
//   - neither: these readings do not explain it (a rise between two of them, or a source they do not cover).
const (
	// kernelEvery is well under workerTick, so that the rise the server saw in one tick is seen here too.
	kernelEvery = 15 * time.Millisecond
	workerTick  = 50 * time.Millisecond
	// kernelKept is how far back the printed readings of a failure go.
	kernelKept = 3 * time.Second
)

// kernelSample is one reading of memory.stat, in bytes.
type kernelSample struct {
	at                                        time.Time
	anon, sock, kernel, slabReclaimable, file int64
}

// judged is what the server takes for its resident memory on cgroup v2, before its forecast.
func (s kernelSample) judged() int64 { return s.anon + s.sock + max(0, s.kernel-s.slabReclaimable) }

func (s kernelSample) String() string {
	return fmt.Sprintf("%s judged_MiB=%d anon_MiB=%d sock_MiB=%d kernel_MiB=%d slab_reclaimable_MiB=%d file_MiB=%d",
		s.at.UTC().Format("15:04:05.000"), s.judged()>>20, s.anon>>20, s.sock>>20, s.kernel>>20, s.slabReclaimable>>20, s.file>>20)
}

// kernelPeaks are the highest judged sum, its largest rise from one reading to the next, and its largest rise within workerTick.
type kernelPeaks struct {
	judged, step, tick int64
	at                 time.Time
}

// take counts s, which follows the readings of before.
func (p *kernelPeaks) take(before []kernelSample, s kernelSample) {
	if v := s.judged(); v > p.judged {
		p.judged, p.at = v, s.at
	}
	if n := len(before); n > 0 {
		p.step = max(p.step, s.judged()-before[n-1].judged())
	}
	for i := len(before) - 1; i >= 0 && s.at.Sub(before[i].at) <= workerTick; i-- {
		p.tick = max(p.tick, s.judged()-before[i].judged())
	}
}

func (p kernelPeaks) String() string {
	return fmt.Sprintf("judged_max_MiB=%d (at %s) largest_step_MiB=%d largest_rise_in_%s_MiB=%d",
		p.judged>>20, p.at.UTC().Format("15:04:05.000"), p.step>>20, workerTick, p.tick>>20)
}

// kernelMeter keeps the peaks of the whole run, the last readings, and a copy of those from when the test was first seen failed.
type kernelMeter struct {
	run      kernelPeaks
	last     []kernelSample
	failedAt time.Time
	before   []kernelSample
}

func (m *kernelMeter) add(s kernelSample) {
	m.run.take(m.last, s)
	m.last = append(m.last, s)
	for s.at.Sub(m.last[0].at) > kernelKept {
		m.last = m.last[1:]
	}
}

// failed keeps the readings up to now, the first time only: later ones are of a server that has freed the memory.
func (m *kernelMeter) failed(at time.Time) {
	if m.failedAt.IsZero() {
		m.failedAt, m.before = at, slices.Clone(m.last)
	}
}

// failure is what is printed of a failed run.
func (m *kernelMeter) failure() string {
	var p kernelPeaks
	var b strings.Builder
	for i, s := range m.before {
		p.take(m.before[:i], s)
		fmt.Fprintf(&b, "\n  %s", s)
	}
	return fmt.Sprintf("the kernel's readings of the last %s before the test was first seen failed, at %s: %s%s",
		kernelKept, m.failedAt.UTC().Format("15:04:05.000"), p, b.String())
}

// cgroupFields reads a file of "name number" lines.
func cgroupFields(file string) (map[string]int64, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for line := range strings.Lines(string(b)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if n, err := strconv.ParseInt(value, 10, 64); err == nil {
			out[name] = n
		}
	}
	return out, nil
}

func readKernel(dir string) (kernelSample, error) {
	s := kernelSample{at: time.Now()}
	f, err := cgroupFields(filepath.Join(dir, "memory.stat"))
	if err != nil {
		return s, err
	}
	for name, to := range map[string]*int64{"anon": &s.anon, "sock": &s.sock, "kernel": &s.kernel, "slab_reclaimable": &s.slabReclaimable, "file": &s.file} {
		v, ok := f[name]
		if !ok {
			return s, fmt.Errorf("memory.stat has no %s", name)
		}
		*to = v
	}
	return s, nil
}

// cgroupTotals adds to s what the kernel counts over the container's whole life. memory.peak holds page cache too, so it is not the
// peak of what the server judges.
func cgroupTotals(s memorySample, dir string) error {
	events, err := cgroupFields(filepath.Join(dir, "memory.events"))
	for k, v := range events {
		s.set("events_"+k, v)
	}
	peak, peakErr := os.ReadFile(filepath.Join(dir, "memory.peak"))
	if peakErr == nil {
		var n int64
		if n, peakErr = strconv.ParseInt(strings.TrimSpace(string(peak)), 10, 64); peakErr == nil {
			s.set("memory_peak", n)
		}
	}
	return errors.Join(err, peakErr)
}

// cgroupOf is the cgroup v2 path in a /proc/<pid>/cgroup file. The root is refused: it would be the count of the whole runner.
func cgroupOf(file string) (string, error) {
	for line := range strings.Lines(file) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok && path.Clean(p) != "/" && path.IsAbs(p) {
			return path.Clean(p), nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 of its own in %q", file)
}

// containerCgroup is the directory of the container's cgroup as the runner sees it.
func containerCgroup(ctx context.Context, name string) (string, error) {
	out, err := deploy.Docker(ctx, "inspect", "--format", "{{.State.Pid}}", name).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker inspect: %v: %s", err, strings.TrimSpace(string(out)))
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		return "", fmt.Errorf("the container has no process: %q", out)
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	p, err := cgroupOf(string(b))
	if err != nil {
		return "", err
	}
	return filepath.Join("/sys/fs/cgroup", filepath.FromSlash(p)), nil
}

// TestTheKernelReadingIsWhatTheServerJudges is container-free, on a directory laid out as a cgroup's.
//
// Mutations: file or slab_reclaimable added to the sum; a missing name read as zero; the root cgroup accepted.
func TestTheKernelReadingIsWhatTheServerJudges(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("memory.stat", "anon 1000\nfile 900000\nkernel 300\nsock 20\nslab_reclaimable 100\nslab 150\n")
	s, err := readKernel(dir)
	if err != nil || s.judged() != 1000+20+300-100 || s.file != 900000 {
		t.Fatalf("read %+v, judged %d, %v", s, s.judged(), err)
	}
	// The server does not let the reclaimable slab take from anon.
	if got := (kernelSample{anon: 1000, kernel: 10, slabReclaimable: 50}).judged(); got != 1000 {
		t.Errorf("more reclaimable slab than kernel memory: judged %d, want 1000", got)
	}
	write("memory.stat", "anon 1000\nkernel 300\nsock 20\nfile 1\n")
	if _, err := readKernel(dir); err == nil {
		t.Error("a memory.stat without slab_reclaimable was read")
	}
	write("memory.events", "low 0\nmax 7\noom 1\noom_kill 1\n")
	write("memory.peak", "5242880\n")
	totals := memorySample{values: map[string]int64{}}
	if err := cgroupTotals(totals, dir); err != nil || totals.values["events_oom_kill"] != 1 || totals.values["memory_peak_MiB"] != 5 {
		t.Errorf("the totals: %s, %v", totals, err)
	}
	if p, err := cgroupOf("0::/system.slice/docker-ab12.scope\n"); err != nil || p != "/system.slice/docker-ab12.scope" {
		t.Errorf("cgroupOf: %q, %v", p, err)
	}
	for _, bad := range []string{"", "0::/\n", "0::/..\n", "12:memory:/docker/ab12\n"} {
		if p, err := cgroupOf(bad); err == nil {
			t.Errorf("cgroupOf(%q) gave %q", bad, p)
		}
	}
}

// TestTheMemoryReadingKeepsWhatCameBeforeTheRefusal is container-free: a server refuses, frees, and goes on, and what is printed
// has to be the rise before that and not the quiet after it.
//
// Mutations: the readings taken after the failure printed instead; a second failure replacing the first; no reading ever dropped;
// the rise within a tick taken from one step only.
func TestTheMemoryReadingKeepsWhatCameBeforeTheRefusal(t *testing.T) {
	const MiB = 1 << 20
	var m kernelMeter
	at := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	read := func(judged int64) {
		at = at.Add(kernelEvery)
		m.add(kernelSample{at: at, anon: judged * MiB})
	}
	for range 1000 {
		read(500)
	}
	for _, v := range []int64{600, 750, 1000, 1000, 1000} {
		read(v)
	}
	seen := at
	m.failed(seen)
	for range 1000 {
		read(400)
	}
	m.failed(at)

	if m.failedAt != seen {
		t.Errorf("the failure is dated %s, it was first seen at %s", m.failedAt, seen)
	}
	if want := int(kernelKept/kernelEvery) + 1; len(m.before) != want || len(m.last) != want {
		t.Errorf("kept %d readings before the failure and %d now, want %d", len(m.before), len(m.last), want)
	}
	got := m.failure()
	// 600 to 1000 took three steps of 15 ms, so 500 to 1000 is within one tick of the server and 400 is the largest step of 250.
	for _, want := range []string{"judged_max_MiB=1000 ", "largest_step_MiB=250 ", "largest_rise_in_50ms_MiB=500\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the failure printout has no %q:\n%.600s", want, got)
		}
	}
	if strings.Contains(got, "judged_MiB=400") {
		t.Error("a reading from after the failure is printed as one before it")
	}
	if m.run.judged != 1000*MiB || m.run.tick != 500*MiB {
		t.Errorf("the run's peaks: %s", m.run)
	}
}
