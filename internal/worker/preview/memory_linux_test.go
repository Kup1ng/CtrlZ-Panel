//go:build linux

package preview

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// memChildEnv marks the run of this test binary that is inside the container. One test function with two halves and not two tests,
// because a test that skips outside its container would fail the GitHub shards, which accept only the skips they list.
const memChildEnv = "CTRLZ_PREVIEW_MEM_CHILD"

// TestAPreviewOfEveryModeFitsTheWorkersMemoryLimit is what the kernel has to decide and the other tests cannot: a preview that opens
// every mode of every filter, at the sizes of the fourth real data run, ends in a cgroup of the worker of the profile mini while the
// heap is busy, because the kernel drops the tables' pages and does not kill the process. The tables and the busy heap together are
// larger than the limit, and there is no swap.
//
// The same test binary runs again in a container with the limit and the GOMEMLIMIT of deploy/compose/profiles/mini.env. Catches:
// tables read into the heap (the container is killed, exit 137), tables pinned in memory (mlock, MAP_POPULATE with MAP_LOCKED), a
// private writable mapping that is written, and a bound below the real catalogue (the job ends catalog_too_large).
func TestAPreviewOfEveryModeFitsTheWorkersMemoryLimit(t *testing.T) {
	if os.Getenv(memChildEnv) == "1" {
		previewUnderTheLimit(t)
		return
	}
	if testing.Short() {
		t.Skip("starts a container")
	}
	limit, goLimit := workerLimits(t)

	lab := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	copySynced(t, self, filepath.Join(lab, "preview.test"), 0o755)
	cur := realSizedVersion(t, filepath.Join(lab, "tables"))
	b, err := json.Marshal(cur)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lab, "version.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}

	name := fmt.Sprintf("ctrlz-preview-mem-%d", os.Getpid())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = deploy.Docker(ctx, "rm", "-f", name).CombinedOutput()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	// The image is the Postgres one only for its glibc: a test binary of a cgo build does not start on a smaller image. Swap is
	// held to zero (memory-swap equal to memory), or anonymous memory could go to disk and hide tables read into the heap.
	out, err := deploy.DockerRun(ctx, deploy.Image("POSTGRES_IMAGE"), []string{
		"--name", name, "--network", "none",
		"--memory", limit, "--memory-swap", limit,
		"-e", "GOMEMLIMIT=" + goLimit, "-e", memChildEnv + "=1",
		"-v", lab + ":/lab:ro", "--entrypoint", "/lab/preview.test",
	}, "-test.run=^TestAPreviewOfEveryModeFitsTheWorkersMemoryLimit$", "-test.v").CombinedOutput()
	t.Logf("in the container:\n%s", out)
	if err != nil {
		t.Fatalf("a preview of every mode did not end under %s (exit 137 is the kernel's kill): %v", limit, err)
	}
	// A binary that ran no test ends well too; the line is printed after the last assertion of the child only.
	if !strings.Contains(string(out), "PREVIEW-MEM done") {
		t.Fatal("the child did not reach its end")
	}
}

// previewUnderTheLimit is the half inside the container.
func previewUnderTheLimit(t *testing.T) {
	limit := cgroupNumber(t, "memory.max", "")

	// The tables are copied inside the container, so their pages are charged to this cgroup and not to whoever wrote them on the
	// host: the worst case, a worker that is the first to read every file.
	dir := t.TempDir()
	files, err := os.ReadDir("/lab/tables")
	if err != nil {
		t.Fatal(err)
	}
	var tableBytes int64
	for _, f := range files {
		tableBytes += copySynced(t, filepath.Join("/lab/tables", f.Name()), filepath.Join(dir, f.Name()), 0o644)
	}
	arts, err := compiler.NewDirArtifacts(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/lab/version.json")
	if err != nil {
		t.Fatal(err)
	}
	var cur store.CatalogVersionRow
	if err := json.Unmarshal(b, &cur); err != nil {
		t.Fatal(err)
	}

	// The busy heap of a worker that is compiling: anonymous memory, every page touched, of such a size that it and the tables
	// together are 32 MiB over the limit. Below GOMEMLIMIT, so the collector does not thrash.
	heap := make([]byte, int64(limit)-tableBytes+32<<20)
	for i := 0; i < len(heap); i += os.Getpagesize() {
		heap[i] = 1
	}

	// As many names as the log gives at most, so the job holds its real result beside the tables.
	rd := &fakeReader{acc: access()}
	for i := range 50_000 {
		rd.groups = append(rd.groups, group(fmt.Sprintf("n%d.example", i), 1, profileP, uuid.Nil))
	}

	every := &everyMode{under: FileCatalog{Artifacts: arts}}
	before := cgroupNumber(t, "memory.events", "max")
	res, err := fileRunner(t, rd, every).judgeAll(context.Background(), uuid.New(), job("relaxed", "strict"), cur)
	if err != nil {
		t.Fatal(err)
	}
	reclaims := cgroupNumber(t, "memory.events", "max") - before
	runtime.KeepAlive(heap)

	if res.Names != 50_000 || every.opened != len(cur.Tables) {
		t.Errorf("judged %d names over %d of %d tables", res.Names, every.opened, len(cur.Tables))
	}
	// Without this the test proves nothing: the job has to have met the limit and lived.
	if reclaims == 0 {
		t.Error("the preview never met the memory limit")
	}
	if n := cgroupNumber(t, "memory.events", "oom_kill"); n != 0 {
		t.Errorf("oom_kill %d", n)
	}
	t.Logf("PREVIEW-MEM limit=%d tables=%d heap=%d peak=%d reclaims=%d", limit, tableBytes, len(heap),
		cgroupNumber(t, "memory.peak", ""), reclaims)
	if !t.Failed() {
		t.Log("PREVIEW-MEM done")
	}
}

// everyMode opens every table of the version whatever the job asks, as a tenant whose profiles have every filter on does.
type everyMode struct {
	under  FileCatalog
	opened int
}

func (e *everyMode) Open(ctx context.Context, cur store.CatalogVersionRow, _ []uint32) (*policy.CatalogSet, func(), error) {
	wires := make([]uint32, 0, len(cur.Tables))
	for _, t := range cur.Tables {
		wires = append(wires, policy.FilterWire(t.FilterWire, t.ModeWire))
	}
	set, release, err := e.under.Open(ctx, cur, wires)
	if err == nil {
		e.opened = len(set.Cat.Filters)
	}
	return set, release, err
}

// realSizedVersion writes the filter tables of the fourth real data run by size (docs/realdata-2026-12-24): the two modes of New
// Domains, which take the two modes of the fixture's `ads` filter so that the judged names are looked up in them, and 32 others that
// share the rest. The keys are spread evenly instead of hashed from names, which a table of this size would need a gigabyte to hold.
func realSizedVersion(t *testing.T, dir string) store.CatalogVersionRow {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	const (
		modeTables = 220_323_136
		month      = 126_412_464
		week       = 33_720_264
		others     = 32
	)
	cur := store.CatalogVersionRow{Version: 7}
	var total int64
	add := func(filter, mode uint16, target int) {
		// A filter table is about 9.3 bytes an entry: the key and its share of the offsets.
		keys := make([]uint64, target*10/93)
		step := math.MaxUint64 / uint64(len(keys))
		for i := range keys {
			keys[i] = uint64(i)*step + uint64(len(cur.Tables))
		}
		f, err := os.CreateTemp(dir, "table-*")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		sum := sha256.New()
		if err := gtable.WriteKeys(io.MultiWriter(f, sum), gtable.KindFilter, 7, testKey, 2, keys); err != nil {
			t.Fatal(err)
		}
		size, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			t.Fatal(err)
		}
		total += size
		hash := sum.Sum(nil)
		if err := os.Rename(f.Name(), filepath.Join(dir, hex.EncodeToString(hash))); err != nil {
			t.Fatal(err)
		}
		cur.Tables = append(cur.Tables, store.CatalogTableRow{FilterWire: filter, ModeWire: mode, Hash: hash})
	}
	add(1, 1, month)
	add(1, 2, week)
	for i := range others {
		add(uint16(2+i), 1, (modeTables-month-week)/others)
	}
	if total < modeTables*9/10 || total > modeTables*11/10 {
		t.Fatalf("the tables are %d bytes, the real ones %d", total, modeTables)
	}
	return cur
}

// workerLimits are the memory limit and GOMEMLIMIT of the worker in the smallest profile, read from the file so that the test
// follows a change of them.
func workerLimits(t *testing.T) (limit, goLimit string) {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "..", "deploy", "compose", "profiles", "mini.env"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		k, v, _ := strings.Cut(strings.TrimSpace(lines.Text()), "=")
		switch k {
		case "MEM_WORKER":
			limit = v
		case "GOMEMLIMIT_WORKER":
			goLimit = v
		}
	}
	if err := lines.Err(); err != nil || limit == "" || goLimit == "" {
		t.Fatalf("mini.env: MEM_WORKER %q, GOMEMLIMIT_WORKER %q, %v", limit, goLimit, err)
	}
	return limit, goLimit
}

// copySynced copies a file and syncs it, so that its pages are clean and the kernel may drop them; it returns the size.
func copySynced(t *testing.T, from, to string, mode os.FileMode) int64 {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		t.Fatal(err)
	}
	// The second close of the success path finds nothing to do.
	defer func() { _ = out.Close() }()
	n, err := io.Copy(out, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return n
}

// cgroupNumber reads a number of this container's cgroup (v2, which the runner and the servers have): a whole file, or the value of
// one key of a file of "key value" lines.
func cgroupNumber(t *testing.T, file, key string) uint64 {
	t.Helper()
	b, err := os.ReadFile("/sys/fs/cgroup/" + file)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		v := line
		if key != "" {
			k, rest, _ := strings.Cut(line, " ")
			if k != key {
				continue
			}
			v = rest
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatalf("%s: %q", file, v)
		}
		return n
	}
	t.Fatalf("%s has no %s", file, key)
	return 0
}
