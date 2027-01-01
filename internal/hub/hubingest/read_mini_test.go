package hubingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// miniProfile is what profiles/mini.env gives the ClickHouse of a server of this profile: the CH_ numbers of its settings and the
// memory of its container.
func miniProfile(t *testing.T) (numbers map[string]string, memory string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRootOf(t), "deploy", "compose", "profiles", "mini.env"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case !ok:
		case k == "MEM_CLICKHOUSE":
			memory = v
		case strings.HasPrefix(k, "CH_"):
			out[k] = v
		}
	}
	return out, memory
}

// miniLabOptions is what the mini test's server has on top of the lab: the memory of the profile's container, and the user that
// reads its counters.
func miniLabOptions(t *testing.T, memory, meterPassword string) []labOption {
	t.Helper()
	return []labOption{withMemory(memory), withMeter(t, meterPassword)}
}

// TestTheMiniLabHasTheMemoryOfItsProfile is container-free: mini's numbers on a server without mini's container are not mini. Such
// a server keeps freed pages, which the product's does not. The loader of the test below was refused (code 241) on such a server at a
// resident memory far over what it had counted itself. That the kept pages made that difference is inferred and not measured: the
// server's forecast of its growth gives the same message, with or without the limit (read_mini_kernel_test.go).
//
// Mutations: miniLabOptions without withMemory; MEM_CLICKHOUSE not read from mini.env; a swap limit over the memory limit.
func TestTheMiniLabHasTheMemoryOfItsProfile(t *testing.T) {
	_, memory := miniProfile(t)
	if !regexp.MustCompile(`^[1-9][0-9]*m$`).MatchString(memory) {
		t.Fatalf("MEM_CLICKHOUSE of mini.env is %q, not a number of MiB", memory)
	}
	var setup labSetup
	for _, o := range miniLabOptions(t, memory, "Pw-lab") {
		o(&setup)
	}
	for _, flag := range []string{"--memory", "--memory-swap"} {
		if i := slices.Index(setup.flags, flag); i < 0 || i+1 >= len(setup.flags) || setup.flags[i+1] != memory {
			t.Errorf("the lab of the profile mini starts with %q, want %s %s", setup.flags, flag, memory)
		}
	}
}

// TestReadersUnderTheLimitsOfMini runs the queries a person makes on a panel of the profile mini against a real server with that
// profile's numbers (p6-ops 9.11, T-570): the Statistics page with its Top lists, the Activity Log, the CSV export and the filter
// mode preview. The sizes tests only add the numbers up, and the other reader tests run with the defaults of the Compose file,
// which are those of small. mini gives one query 48 MiB and not 80: a query that needs more answers analytics_too_heavy on an
// ordinary page of a rebuilt 6 GB server, and only a run like this one says so. The loaded data is that of the CI shape of
// TestReadersOverLoadedTables, not the size of 100 users. The server's container has the profile's memory too, and a failure prints
// what the server held (read_mini_memory_test.go, read_mini_kernel_test.go).
//
// Mutations: the server started without the profile's memory limit (the allocator keeps freed pages); CH_QUERY_MAX_MEMORY or
// CH_API_USER_MAX_MEMORY of mini.env cut to a size the queries do not fit; a reader query that holds a whole range in memory; the
// profile's numbers not reaching the server (the settings are read back).
func TestReadersUnderTheLimitsOfMini(t *testing.T) {
	// Throwaway branch: ten runs with the profile's container, and five loads on a server without its limit, for the numbers.
	for i := range 1 {
		t.Run("limited"+strconv.Itoa(i), func(t *testing.T) { miniReaders(t, true) })
	}
	for i := range 14 {
		t.Run("unlimited"+strconv.Itoa(i), func(t *testing.T) { miniReaders(t, false) })
	}
}

func miniReaders(t *testing.T, limited bool) {
	limits, memory := miniProfile(t)
	containerMiB, err := strconv.ParseInt(strings.TrimSuffix(memory, "m"), 10, 64)
	if err != nil {
		t.Fatalf("MEM_CLICKHOUSE of mini.env: %v", err)
	}
	// The lab takes every CH_ variable of the Compose service from the test's environment.
	for k, v := range limits {
		t.Setenv(k, v)
	}
	s := readShapeFromEnv()
	// A refusal is a failure here, whatever the size of the run: the limits are what is under test.
	s.full = false
	s.turns = admission.AnalyticsProcessTurnsMini
	// The limits under test are the readers'; the loader is no part of the product and must fit beside them.
	s.lean = true
	meterPassword := "Pw" + uuid.NewString()
	options := miniLabOptions(t, memory, meterPassword)
	if !limited {
		options, containerMiB = options[1:], 0
	}
	lab := startCHLab(t, options...)
	watchMiniMemory(t, lab, meterPassword, containerMiB)
	requireKnownCaches(t, lab)
	now := time.Now().UTC()
	tenants := readTenants(s)
	loadReadData(t, lab, s, tenants, now)
	if !limited {
		return
	}
	e := newReadEnv(t, lab, s, tenants, now)

	preview, err := analytics.Connect(analytics.ConnConfig{Addr: lab.addr, User: "ctrlz_preview", Password: secret.New(lab.pw["preview"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = preview.Close() })
	api, err := analytics.Connect(analytics.ConnConfig{Addr: lab.addr, User: "ctrlz_api", Password: secret.New(lab.pw["api"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close() })
	// The server has the profile's numbers and not the defaults: without this the test would pass with small's and say nothing.
	for _, c := range []struct {
		user            string
		conn            analytics.Conn
		setting, number string
	}{
		{"ctrlz_api", api, "max_memory_usage", "CH_QUERY_MAX_MEMORY"},
		{"ctrlz_api", api, "max_memory_usage_for_user", "CH_API_USER_MAX_MEMORY"},
		{"ctrlz_preview", preview, "max_memory_usage_for_user", "CH_QUERY_MAX_MEMORY"},
	} {
		// No deadline on the context: the driver would send one as max_execution_time, which the profile bounds.
		rows, err := c.conn.Query(context.Background(), "SELECT toUInt64(getSetting('"+c.setting+"'))")
		if err != nil {
			t.Fatalf("%s: %v", c.user, err)
		}
		var got uint64
		for rows.Next() {
			if err := rows.Scan(&got); err != nil {
				t.Fatalf("%s: %v", c.user, err)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatalf("%s: %v", c.user, err)
		}
		if want := limits[c.number]; strconv.FormatUint(got, 10) != want {
			t.Fatalf("%s runs with %s=%d, mini.env says %s=%q: this run would not be of the profile mini", c.user, c.setting, got, c.number, want)
		}
	}

	for _, r := range statisticsRanges {
		e.meter.reset()
		e.pages(t, "mini_statistics", r.name, analytics.Range{From: now.Add(-r.back), To: now}, s.pages, statisticsPage)
	}
	for _, q := range []struct{ name, q string }{{"substring", "h1a"}, {"rare", "needle-q7f3"}} {
		e.meter.reset()
		e.pages(t, "mini_log_"+q.name, "7d", analytics.Range{}, s.pages, []pageRequest{e.logRequest("log_"+q.name, q.q)})
	}

	// The worst case the limit of the user is computed for: the log's pages on every turn and three exports beside them.
	tn := tenants[0]
	var exports sync.WaitGroup
	for range 3 {
		exports.Go(func() {
			ctx := context.Background()
			acc, err := e.reader.LoadAccess(ctx, tn.id)
			if err != nil {
				t.Errorf("export: %v", err)
				return
			}
			rows, foreign := 0, 0
			truncated, err := e.reader.Open(ctx, tn.id, acc).Export(ctx, analytics.LogQuery{From: now.AddDate(0, 0, -7), To: now},
				func(r analytics.LogRow) error {
					rows++
					if !tn.hasEndpoint(r.EndpointID) {
						foreign++
					}
					return nil
				})
			// Seven days of the heavy account hold more rows than an export gives, so a whole one is cut at the bound.
			if err != nil || !truncated || rows != analytics.MaxExportRows || foreign != 0 {
				t.Errorf("export: %d rows (%d of another account), truncated %v, error %v; want %d rows of this account, cut",
					rows, foreign, truncated, err, analytics.MaxExportRows)
			}
		})
	}
	e.meter.reset()
	e.pages(t, "mini_log_newest", "7d", analytics.Range{}, s.pages, []pageRequest{e.logRequest("log_newest", "")})
	exports.Wait()

	// The filter mode preview of the worker, on its own user, over the longest range it takes.
	pr, err := analytics.New(analytics.Config{Conn: preview, Dir: readDirectory{tenants}, Adm: admission.NewAnalytics(admission.AnalyticsConfig{}),
		Deadline: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	acc, err := pr.LoadAccess(ctx, tn.id)
	if err != nil {
		t.Fatal(err)
	}
	scope, profile, from := pr.Open(ctx, tn.id, acc), tn.profs[0], now.AddDate(0, 0, -7)
	var names []string
	seen := map[uuid.UUID]bool{}
	if _, err := scope.PreviewNames(ctx, profile, from, now, true, func(n analytics.PreviewName) error {
		seen[n.ProfileID] = true
		if len(names) < 2000 {
			names = append(names, n.Name)
		}
		return nil
	}); err != nil {
		t.Fatalf("the preview's names: %v", err)
	}
	if len(names) == 0 || !seen[profile] {
		t.Fatalf("the preview read %d names and no group of the profile it asked for", len(names))
	}
	if series, err := scope.PreviewSeries(ctx, profile, names, from, now); err != nil || len(series) == 0 {
		t.Errorf("the preview's series: %d points, %v", len(series), err)
	}
	if _, err := scope.PreviewCoverage(ctx, profile, from, now); err != nil {
		t.Errorf("the preview's coverage: %v", err)
	}
}
