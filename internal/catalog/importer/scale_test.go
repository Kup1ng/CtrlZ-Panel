package importer

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The build of T-158 at the size of D31 (p6-catalog 6.4 and 17.6), over synthetic lists. It goes the way the worker goes: the lists are gzip
// files in the importer's own raw tree, the input is made by buildInput from a snapshot that holds the rows of a version in force, and the
// tables are written to and read back from the same Disk.
//
// With CTRLZ_SCALE=1 it runs at full size, on a machine with a few GB of free disk and without -race; scripts/catalog-scale.sh is that run, and it
// reads the log for this test's name and for the first line logged below, so a change of either is a change of the script. Without it every list of
// a source is a thousandth, so the harness is compiled and run in every shard and does not rot; it does not skip, because a shard fails on a skip nobody
// listed. The base is the full one in both, with its never-proxied list and the floors of S11 on as on a worker: a run at size differs from the
// one every shard makes only in the entries of the lists, so it does not meet a floor or a limit of the base for the first time there.
//
// What it does not say: the real lists differ in name length, in overlap and in the shapes their parsers meet (that is R1, 17.7), and the
// worker also holds the compiler and a preview while it builds (17.6).

const (
	scaleEnv = "CTRLZ_SCALE"
	// The size of D31.
	scaleFilterEntries = 22_000_000
	scaleCategoryNames = 15_000_000
	scaleServices      = 1016
	scaleIranian       = 78
	scaleNeverProxied  = 129_904
	scaleNeverHosts    = 1_410
	// scaleRules is the rules of one service's geosite list, ownNames the names of each file of the base that is a source.
	scaleRules = 20
	ownNames   = 3
	// The worker of the smallest profile (deploy/compose/profiles/mini.env): the container's limit and the Go soft limit under
	// it. The build has to fit the tightest worker a server may run; TestTheScaleRunIsTheSmallestWorker holds the two numbers
	// to the file.
	workerMemory   = 576 << 20
	workerSoftHeap = 512 << 20
)

// The scale run judges the worker of the smallest profile, so its two numbers are that file's.
//
// Mutations: MEM_WORKER or GOMEMLIMIT_WORKER of mini.env changed without the constants of the run.
func TestTheScaleRunIsTheSmallestWorker(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/compose/profiles/mini.env")
	if err != nil {
		t.Fatal(err)
	}
	text := "\n" + strings.ReplaceAll(string(raw), "\r\n", "\n")
	for line, want := range map[string]int{"MEM_WORKER=%dm": workerMemory >> 20, "GOMEMLIMIT_WORKER=%dMiB": workerSoftHeap >> 20} {
		if !strings.Contains(text, "\n"+fmt.Sprintf(line, want)+"\n") {
			t.Errorf("mini.env has no line "+line+": the scale run does not judge the smallest worker", want)
		}
	}
}

// scaleSizes is the entries of each list at full size. The four files of hagezi-nrd hold that many each. The sizes are chosen so that the modes
// add up to the 22 million filter entries of D31 and the broadest modes of the native filters to its 15 million category names.
func scaleSizes() map[string]int {
	s := map[string]int{
		"hagezi/light": 150_000, "hagezi/multi": 300_000, "hagezi/pro": 250_000, "hagezi/pro.plus": 300_000, "hagezi/ultimate": 350_000,
		"hagezi/tif": 1_200_000, "hagezi/tif.medium": 400_000, "hagezi/tif.mini": 100_000, "hagezi/nsfw": 100_000, "hagezi/fake": 100_000,
		"hagezi/social": 100_000, "hagezi/anti.piracy": 100_000, "hagezi/urlshortener": 30_000, "hagezi/doh-vpn-proxy-bypass": 100_000,
		"hagezi/gambling": 600_000, "hagezi/dyndns": 50_000, "hagezi-nrd": 2_300_000,
		"shadowwhisperer/adult": 500_000, "shadowwhisperer/ai": 100_000, "shadowwhisperer/cryptocurrency": 100_000,
		"shadowwhisperer/dating": 100_000, "shadowwhisperer/scam": 100_000, "ut1/dating": 100_000, "ut1/drogue": 20_000,
		"ut1/filehosting": 200_000, "ut1/games": 100_000, "oisd/nsfw": 400_000, "oisd/small": 50_000, "oisd/big": 400_000,
		"stevenblack/fakenews": 5_000, "stevenblack/unified": 200_000, "nocoin": 1_000, "perflyst/smarttv": 1_000,
		"phishing-database": 900_000, "durablenapkin": 5_000, "1hosts/lite": 150_000, "1hosts/xtra": 300_000, "adguard-dns": 150_000,
		"bootmortis": 5_000, "geosite/category-ir": 5_000,
		"own/clickbait": ownNames, "own/drugs": ownNames, "own/government": ownNames,
	}
	for _, v := range []string{"amazon", "lgwebos", "roku", "samsung", "xiaomi", "huawei", "vivo", "oppo-realme"} {
		s["hagezi/native."+v] = 10_000
	}
	for _, l := range []string{"porn", "ai-!cn", "ai-cn", "cryptocurrency", "ddns", "netdisk-!cn", "games", "public-tracker", "pt", "urlshortner",
		"vpnservices"} {
		s["geosite/category-"+l] = 3_000
	}
	return s
}

// thirdPartyFilters are the filters of kind third_party in the seed of migration 0071; every other one is native and gives categories.
func thirdPartyFilters() []string {
	return []string{"1hosts-lite", "1hosts-xtra", "adguard-dns", "hagezi-light", "hagezi-normal", "hagezi-pro", "hagezi-pro-plus", "hagezi-tif",
		"hagezi-ultimate", "oisd-basic", "oisd-full", "stevenblack-unified"}
}

// expectedEntries is what the tables must hold when every list was read in full: the names are distinct, so a mode is the sum of its sources.
// native is the sum over the broadest mode of each native filter, which is what the category table is made of beside the services.
func expectedEntries(reg *source.Registry, sizes map[string]int) (modes map[source.ModeKey]int, filters, native int) {
	modes = map[source.ModeKey]int{}
	broad := map[string]source.ModeKey{}
	rank := func(mode string) int { return slices.Index([]string{"last_month", "strict"}, mode) }
	for _, m := range reg.Modes() {
		for _, id := range m.Sources {
			n := sizes[id]
			if s, _ := reg.Get(id); len(s.URLs) > 1 && m.Key.Mode() != "last_week" {
				n *= len(s.URLs)
			}
			modes[m.Key] += n
		}
		filters += modes[m.Key]
		if cur, ok := broad[m.Key.Filter()]; !ok || rank(m.Key.Mode()) > rank(cur.Mode()) {
			broad[m.Key.Filter()] = m.Key
		}
	}
	for filter, k := range broad {
		if !slices.Contains(thirdPartyFilters(), filter) {
			native += modes[k]
		}
	}
	return modes, filters, native
}

// scaleName appends the i-th name of the list `tag`. The label is a permutation of the number, so no two names are one and neither gzip nor the
// sort of the keys gets an ordered input.
func scaleName(b []byte, i, tag int) []byte {
	b = append(b, 'h')
	b = strconv.AppendUint(b, uint64(uint32(i)*2654435761), 16)
	b = append(b, ".l"...)
	b = strconv.AppendInt(b, int64(tag), 10)
	return append(b, ".example.com"...)
}

// gzStream gives a file that is written while it is read, so a list of millions of lines is never held in memory.
func gzStream(write func(w *bufio.Writer)) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) {
		pr, pw := io.Pipe()
		go func() {
			zw, err := gzip.NewWriterLevel(pw, gzip.BestSpeed)
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			w := bufio.NewWriterSize(zw, 1<<16)
			write(w)
			err = w.Flush() // a failed write stays in the writer and comes out here
			if err == nil {
				err = zw.Close()
			}
			_ = pw.CloseWithError(err)
		}()
		return pr, nil
	}
}

// scaleList writes a list of n names in the format of its source, with the header the parsers require.
func scaleList(format source.Format, n, tag int) func(w *bufio.Writer) {
	return func(w *bufio.Writer) {
		comment, before, after := "#", "", "\n"
		switch format {
		case source.FormatHosts:
			before = "0.0.0.0 "
		case source.FormatAdblockDNS:
			comment, before, after = "!", "||", "^\n"
		}
		fmt.Fprintf(w, "%[1]s Title: scale\n%[1]s Version: 2026.1201.0000.1\n%[1]s Last modified: 1 Dec 2026 00:00 UTC\n%[1]s Number of entries: %[2]d\n",
			comment, n)
		var line []byte
		for i := range n {
			line = append(line[:0], before...)
			line = scaleName(line, i, tag)
			line = append(line, after...)
			_, _ = w.Write(line)
		}
	}
}

// scaleBase is the base at full size: 1,016 services, of which the 78 Iranian ones have a .ir domain and one that joins the never-proxied list,
// and the rows of that list.
func scaleBase(t *testing.T) (body []byte, never []store.CatalogNoRedirect, lists map[string][]build.ImportRow) {
	t.Helper()
	cats := check.Categories()
	lists = map[string][]build.ImportRow{}
	var svcs []string
	for i := 1; i <= scaleServices; i++ {
		slug := fmt.Sprintf("svc%04d", i)
		if i <= scaleIranian {
			svcs = append(svcs, svcJSON(slug, i, cats[i%len(cats)], true, slug+".ir", slug+".example.info"))
			continue
		}
		s := svcJSON(slug, i, cats[i%len(cats)], false, slug+".example.info")
		svcs = append(svcs, strings.Replace(s, `"geosite":[]`, `"geosite":["s-`+slug+`"]`, 1))
		for j := range scaleRules {
			lists[slug] = append(lists[slug], build.ImportRow{Kind: check.KindDomain, Pattern: fmt.Sprintf("g%02d-%s.example.dev", j, slug)})
		}
	}
	var nr strings.Builder
	for i := range scaleNeverProxied {
		scope, pattern := check.ScopeDomain, fmt.Sprintf("nr%06d.example.org", i)
		if i < scaleNeverHosts {
			scope, pattern = check.ScopeHost, fmt.Sprintf("host%06d.example.org", i)
		}
		fmt.Fprintf(&nr, "%s %s\n", scope, pattern)
		never = append(never, store.CatalogNoRedirect{Pattern: pattern, Scope: string(scope), Origin: string(check.OriginBase)})
	}
	names := func(format string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format+"\n", i)
		}
		return b.String()
	}
	fsys := baseMap()
	for file, content := range map[string]string{
		base.FileServices:   "[" + strings.Join(svcs, ",") + "]",
		base.FileNoRedirect: nr.String(),
		base.FileProtected:  names("pr%03d.example.net", 120),
		base.FileDenylist:   names("dn%02d.example.net", 60),
		base.FileClickbait:  names("clickbait%d.example.com", ownNames),
		base.FileDrugs:      names("drugs%d.example.com", ownNames),
		base.FileGovernment: names("gov%d.example.com", ownNames),
	} {
		fsys[file].Data = []byte(content)
	}
	files, err := base.ReadFS(fsys)
	if err != nil {
		t.Fatal(err)
	}
	if body, err = base.WriteTar(files); err != nil {
		t.Fatal(err)
	}
	return body, never, lists
}

// scaleSnapshot puts every list into the raw tree and returns the snapshot an importer would have read for this build.
func scaleSnapshot(t *testing.T, c *Catalog, sizes map[string]int) *snapshot {
	t.Helper()
	body, never, imported := scaleBase(t)
	s := &snapshot{now: t0, sources: map[string]store.CatalogSource{}, accepted: map[string]store.CatalogRevision{}, baseBody: body,
		rows: never, imported: imported, override: readOverrides(nil, nil), decided: map[string]bool{}}

	export := map[string]func(w *bufio.Writer){}
	length := map[string]int{}
	for i, src := range c.cfg.Reg.Sources() {
		if !isCatalogClass(string(src.Class)) {
			continue
		}
		sum := sha256.Sum256([]byte(c.filesDir(src)))
		s.accepted[src.ID] = store.CatalogRevision{ID: uuid.New(), SourceID: src.ID, SHA256: sum[:], UpstreamTime: &s.now, State: revAccepted}
		if !c.ownsFiles(src) || src.ID == "geosite" {
			continue
		}
		n, ok := sizes[src.ID]
		if !ok {
			t.Fatalf("source %s has no size: give it one in scaleSizes", src.ID)
		}
		if src.Cut != nil {
			// A cut of the export: its names are a list of the export's file.
			tag := i * 8
			length[src.Cut.List] = n
			export[src.Cut.List] = func(w *bufio.Writer) {
				var line []byte
				for j := range n {
					line = append(line[:0], "      - domain:"...)
					line = append(scaleName(line, j, tag), '\n')
					_, _ = w.Write(line)
				}
			}
			continue
		}
		var files []RawFile
		for f, name := range dataNames(src) {
			files = append(files, RawFile{Name: name, Src: gzStream(scaleList(src.Format, n, i*8+f))})
		}
		if err := c.cfg.Disk.PutRaw(c.filesDir(src), sum[:], files); err != nil {
			t.Fatal(err)
		}
	}
	for slug, rules := range imported {
		list := "s-" + slug
		length[list] = len(rules)
		export[list] = func(w *bufio.Writer) {
			for _, r := range rules {
				fmt.Fprintf(w, "      - domain:%s\n", r.Pattern)
			}
		}
	}
	geo, ok := c.cfg.Reg.Get("geosite")
	if !ok {
		t.Fatal("no geosite source")
	}
	write := func(w *bufio.Writer) {
		_, _ = w.WriteString("lists:\n")
		for _, list := range slices.Sorted(maps.Keys(export)) {
			fmt.Fprintf(w, "  - name: %s\n    length: %d\n    rules:\n", list, length[list])
			export[list](w)
		}
	}
	if err := c.cfg.Disk.PutRaw(c.filesDir(geo), s.accepted[geo.ID].SHA256, []RawFile{{Name: dataNames(geo)[0], Src: gzStream(write)}}); err != nil {
		t.Fatal(err)
	}

	// The filters and modes as the seed has them: the native filters are 1 to 20.
	var native, third int64 = 0, 999
	seen := map[string]bool{}
	for i, m := range c.cfg.Reg.Modes() {
		f := m.Key.Filter()
		if !seen[f] {
			seen[f] = true
			info := store.CatalogFilterInfo{ID: f, State: "available", Native: !slices.Contains(thirdPartyFilters(), f)}
			if info.Native {
				native++
				info.WireID = native
			} else {
				third++
				info.WireID = third
			}
			s.filters = append(s.filters, info)
		}
		s.modes = append(s.modes, store.CatalogModeRow{Filter: f, Mode: m.Key.Mode(), WireID: int64(i + 1)})
	}
	if native != 20 {
		t.Fatalf("%d native filters, the seed has 20: thirdPartyFilters is out of date", native)
	}
	for i := 1; i <= scaleServices; i++ {
		s.services = append(s.services, store.CatalogSvc{Slug: fmt.Sprintf("svc%04d", i), WireID: int64(i)})
	}
	return s
}

// scalePeak is the most the Go runtime held (what GOMEMLIMIT counts, and nearly all of what the container's limit counts for this process) and the
// most that was in heap objects.
type scalePeak struct{ held, objects uint64 }

// watchMemory samples the runtime until the returned function is called, which gives the peaks.
func watchMemory(t *testing.T) func() scalePeak {
	done := make(chan struct{})
	out := make(chan scalePeak, 1)
	var p scalePeak
	go func() {
		sample := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"},
			{Name: "/memory/classes/heap/objects:bytes"}}
		// The build is over when done is closed; until then every look takes a sample. The limit is longer than go test lets this package run.
		if testwait.Holds(2*time.Hour, 10*time.Millisecond, func() bool {
			metrics.Read(sample)
			p.held = max(p.held, sample[0].Value.Uint64()-sample[1].Value.Uint64())
			p.objects = max(p.objects, sample[2].Value.Uint64())
			select {
			case <-done:
				return true
			default:
				return false
			}
		}) {
			out <- p
		}
	}()
	return func() scalePeak {
		t.Helper()
		close(done)
		return testwait.Receive(t, out, time.Minute, "the last sample of the memory")
	}
}

// Mutations that fail it: a list that is not read to its end or a file of New Domains that is left out (the counts); a build that needs more
// than the worker's container (the peak, at full size); one that takes more than 15 minutes (the time, at full size); a change of the sizes or of
// the registry that leaves the full run under D31 (the totals, in every run); a floor of S11 that rises over the base of D31, which refuses the
// build (in every run).
func TestCatalogBuildAtTheSizeOfD31(t *testing.T) {
	// Only the values somebody means are taken: a job that set "true" would otherwise pass without having run at size.
	var full bool
	switch v := os.Getenv(scaleEnv); v {
	case "1":
		full = true
	case "", "0":
	default:
		t.Fatalf("%s is %q: set it to 1 for the run at the size of D31, or leave it unset", scaleEnv, v)
	}
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	sizes := scaleSizes()
	for id := range sizes {
		if _, ok := reg.Get(id); !ok {
			t.Fatalf("scaleSizes names %s, which the registry does not have", id)
		}
	}
	if _, filters, native := expectedEntries(reg, sizes); filters < scaleFilterEntries || native < scaleCategoryNames {
		t.Fatalf("the full run would have %d filter entries and %d category names, under D31", filters, native)
	}
	if !full {
		for id, n := range sizes {
			if !strings.HasPrefix(id, "own/") {
				sizes[id] = max(1, n/1000)
			}
		}
	}

	disk, err := OpenDisk(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	// Lab stays false: the floors of S11 are on, as on a worker.
	c, err := New(Config{DB: newFakeDB(t0), Reg: reg, Disk: disk})
	if err != nil {
		t.Fatal(err)
	}
	s := scaleSnapshot(t, c, sizes)

	old := debug.SetMemoryLimit(workerSoftHeap)
	defer debug.SetMemoryLimit(old)
	runtime.GC()
	debug.FreeOSMemory()
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.BuildLimit)
	defer cancel()
	stop := watchMemory(t)
	start := time.Now()
	b, err := parseBase(s.baseBody)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	out, err := build.Run(ctx, c.buildInput(s, 1, []byte("scale-run-key-16"), b, nil))
	took := time.Since(start)
	peak := stop()
	if err != nil {
		t.Fatalf("the build failed after %s with %d MiB held: %v", took, peak.held>>20, err)
	}

	modes, _, native := expectedEntries(reg, sizes)
	filterEntries := 0
	for _, m := range out.Filters {
		filterEntries += m.Entries
		if m.Entries != modes[m.Key] {
			t.Errorf("%s holds %d entries, its lists %d", m.Key, m.Entries, modes[m.Key])
		}
	}
	if len(out.Filters) != len(modes) {
		t.Errorf("%d filter tables for %d modes", len(out.Filters), len(modes))
	}
	domains := 0
	for _, sv := range out.Services {
		domains += len(sv.Domains)
	}
	if len(out.Services) != scaleServices || domains != scaleIranian*2+(scaleServices-scaleIranian)*(1+scaleRules) {
		t.Errorf("%d services with %d domains", len(out.Services), domains)
	}
	if out.Category.Entries != native+domains {
		t.Errorf("the category table holds %d names, want %d", out.Category.Entries, native+domains)
	}
	if len(out.Rows) < scaleNeverProxied {
		t.Errorf("%d never-proxied rows of %d in the base", len(out.Rows), scaleNeverProxied)
	}

	t.Logf("T-158 (%s=%q): %d filter entries, %d category names, %d services, %d never-proxied rows", scaleEnv, os.Getenv(scaleEnv), filterEntries,
		out.Category.Entries, len(out.Services), len(out.Rows))
	t.Logf("T-158: built in %s (limit 15m, target 3m); peak held %d MiB of the worker's %d MiB (GOMEMLIMIT %d MiB), peak heap objects %d MiB",
		took.Round(time.Millisecond), peak.held>>20, workerMemory>>20, workerSoftHeap>>20, peak.objects>>20)
	if took > 15*time.Minute {
		t.Errorf("the build took %s, over the 15 minutes of T-158", took)
	}
	if peak.held > workerMemory {
		t.Errorf("the build held %d MiB, over the %d MiB of the worker's container", peak.held>>20, workerMemory>>20)
	}
}
