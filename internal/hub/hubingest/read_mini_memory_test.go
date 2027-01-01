package hubingest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// The memory of the mini lab's server (runs 51678379700 and 53051006141). A refusal of "(total) memory limit exceeded" names one
// resident number that several causes make, and the numbers move within milliseconds, so they are recorded while the load and the
// queries run and printed when the test fails: the server's own counters here, the kernel's count in read_mini_kernel_test.go, which
// also says how the two are read.

// meterUser is a user of the lab alone that reads the server's own counters. ctrlz.xml closes the system tables and no user of the
// product is widened for a test.
const meterUser = "lab_meter"

// withMeter adds meterUser with that password to the server.
func withMeter(t *testing.T, password string) labOption {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ctrlz-lab-meter.xml")
	xml := fmt.Sprintf(`<clickhouse><users><ctrlz_%s>
  <password_sha256_hex>%x</password_sha256_hex><profile>default</profile><networks><ip>::/0</ip></networks>
  <grants>
    <query>GRANT SELECT ON system.asynchronous_metrics</query>
    <query>GRANT SELECT ON system.metrics</query>
    <query>GRANT SELECT ON system.events</query>
    <query>GRANT SELECT ON system.server_settings</query>
  </grants>
</ctrlz_%[1]s></users></clickhouse>
`, meterUser, sha256.Sum256([]byte(password)))
	if err := os.WriteFile(p, []byte(xml), 0o444); err != nil {
		t.Fatal(err)
	}
	return func(s *labSetup) {
		s.flags = append(s.flags, "-v", p+":/etc/clickhouse-server/users.d/ctrlz-lab-meter.xml:ro")
	}
}

// qMeter reads what tells the causes apart: what the server tracked, what it holds resident, what its allocator keeps of it, and
// how often it purged and refused.
const qMeter = `SELECT metric, toInt64(value) FROM system.metrics
WHERE metric IN ('MemoryTracking', 'MergesMutationsMemoryTracking', 'Merge', 'PartMutation')
UNION ALL SELECT metric, toInt64(value) FROM system.asynchronous_metrics
WHERE metric IN ('MemoryResident', 'CGroupMemoryUsed', 'CGroupMemoryTotal', 'jemalloc.allocated', 'jemalloc.active', 'jemalloc.resident',
  'jemalloc.metadata', 'jemalloc.retained', 'jemalloc.arenas.all.pdirty', 'jemalloc.arenas.dirty_decay_ms')
UNION ALL SELECT event, toInt64(value) FROM system.events WHERE event IN ('MemoryAllocatorPurge', 'QueryMemoryLimitExceeded')`

// memorySample is one reading. A value with the suffix _MiB is in MiB, the others are counts or milliseconds.
type memorySample struct {
	at     time.Time
	values map[string]int64
	// err is a source that did not answer: a server at its limit may refuse the reading too, and that is part of the evidence.
	err error
}

func (s memorySample) String() string {
	names := make([]string, 0, len(s.values))
	for k := range s.values {
		names = append(names, k)
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString(s.at.UTC().Format("15:04:05.000"))
	for _, k := range names {
		fmt.Fprintf(&b, " %s=%d", k, s.values[k])
	}
	if s.err != nil {
		fmt.Fprintf(&b, " not read: %v", s.err)
	}
	return b.String()
}

// set files one number under a name that says its unit.
func (s memorySample) set(name string, v int64) {
	switch {
	case name == "jemalloc.arenas.all.pdirty": // pages of 4 KiB
		s.values["dirty_pages_MiB"] = v * 4096 >> 20
	case name == "Merge", name == "PartMutation", name == "MemoryAllocatorPurge", name == "QueryMemoryLimitExceeded",
		name == "jemalloc.arenas.dirty_decay_ms", strings.HasPrefix(name, "events_"):
		s.values[name] = v
	default:
		s.values[name+"_MiB"] = v >> 20
	}
}

// readMemory reads the server's own counters. The server brings them up to date once a second at most (the asynchronous metrics).
func readMemory(conn clickhouse.Conn) memorySample {
	s := memorySample{at: time.Now(), values: map[string]int64{}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := conn.Query(ctx, qMeter)
	if err != nil {
		s.err = err
		return s
	}
	for rows.Next() {
		var name string
		var v int64
		if err := rows.Scan(&name, &v); err != nil {
			s.err = errors.Join(err, rows.Close())
			return s
		}
		s.set(name, v)
	}
	s.err = errors.Join(rows.Err(), rows.Close())
	return s
}

// watchMiniMemory first proves that the server is one of the profile, with containerMiB of memory and the allocator mode that
// comes with it, and logs what it holds before the load. Then it reads the server once a second and the kernel's count every
// kernelEvery until the test ends, logs the peaks, and after a failure prints the readings up to it.
func watchMiniMemory(t *testing.T, lab *chLab, password string, containerMiB int64) {
	t.Helper()
	lab.pw[meterUser] = password
	conn := lab.connAs(meterUser)
	first := readMemory(conn)
	if first.err != nil {
		t.Fatalf("the memory of the server: %s", first)
	}
	if got, ok := first.values["CGroupMemoryTotal_MiB"]; containerMiB > 0 && (!ok || got != containerMiB) {
		t.Fatalf("the server sees %d MiB of memory (read: %v), a container of the profile mini has %d: %s", got, ok, containerMiB, first)
	}
	if got, ok := first.values["jemalloc.arenas.dirty_decay_ms"]; containerMiB > 0 && (!ok || got != 0) {
		t.Fatalf("the allocator keeps freed pages for %d ms (read: %v), on a server of the profile mini it returns them at once: %s", got, ok, first)
	}
	// A run without the kernel's half would leave a later refusal half explained.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir, err := containerCgroup(ctx, lab.name)
	if err != nil {
		t.Fatalf("the cgroup of the server: %v", err)
	}
	// The limit of the directory shows that it is this container's and no other.
	if limit, err := os.ReadFile(filepath.Join(dir, "memory.max")); containerMiB > 0 && (err != nil || strings.TrimSpace(string(limit)) != strconv.FormatInt(containerMiB<<20, 10)) {
		t.Fatalf("memory.max of %s is %q (%v), want %d MiB", dir, limit, err, containerMiB)
	}
	idle, err := readKernel(dir)
	if err != nil {
		t.Fatalf("the kernel's count of the container: %v", err)
	}
	// Logged on a green run too: it is what a server of this size holds before any work.
	t.Logf("LOAD mini-memory before the load: %s; the kernel: %s", first, idle)

	var meter kernelMeter
	meter.add(idle)
	var kernelErr error
	peaks := memorySample{values: map[string]int64{}}
	var last, atFailure []memorySample
	record := func(s memorySample) {
		for k, v := range s.values {
			peaks.values[k] = max(peaks.values[k], v)
		}
		if last = append(last, s); len(last) > 10 {
			last = last[1:]
		}
		// A query that fails does not end the test, so the readings around it are kept before later ones push them out.
		if atFailure == nil && t.Failed() {
			atFailure = slices.Clone(last)
		}
	}
	record(first)
	stop := make(chan struct{})
	var readers sync.WaitGroup
	every := func(period time.Duration, read func()) {
		readers.Go(func() {
			tick := time.NewTicker(period)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					read()
				}
			}
		})
	}
	every(time.Second, func() { record(readMemory(conn)) })
	// On its own goroutine: a server at its limit may answer late, and the kernel's count must not wait for it.
	every(kernelEvery, func() {
		if s, err := readKernel(dir); err != nil {
			kernelErr = err
		} else {
			meter.add(s)
		}
		if t.Failed() {
			meter.failed(time.Now())
		}
	})
	// Cleanups run last first, so this one still has the connection and the container.
	t.Cleanup(func() {
		close(stop)
		readers.Wait()
		// A fatal failure can end the test before the next reading.
		if t.Failed() {
			meter.failed(time.Now())
		}
		record(readMemory(conn))
		peaks.at = time.Now()
		totals := memorySample{at: time.Now(), values: map[string]int64{}}
		totals.err = cgroupTotals(totals, dir)
		t.Logf("LOAD mini-memory peaks of the readings: %s; the kernel: %s; the container: %s", peaks, meter.run, totals)
		if !t.Failed() {
			return
		}
		t.Logf("memory: %s", meter.failure())
		if kernelErr != nil {
			t.Logf("memory: a reading of the kernel's count failed: %v", kernelErr)
		}
		for _, s := range atFailure {
			t.Logf("memory: the server: %s", s)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		state, err := deploy.Docker(ctx, "inspect", "--format", "{{.State.Status}}, OOM killed {{.State.OOMKilled}}", lab.name).CombinedOutput()
		thp, thpErr := os.ReadFile("/sys/kernel/mm/transparent_hugepage/enabled")
		t.Logf("memory: the container is %s (%v); transparent huge pages: %s (%v)", strings.TrimSpace(string(state)), err,
			strings.TrimSpace(string(thp)), thpErr)
	})
}
