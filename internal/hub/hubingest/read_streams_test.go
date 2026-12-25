package hubingest

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// The live streams of 11.6 ("100 streams at most 15 percent of one ClickHouse core"): each stream polls as the handler does (8.3),
// its Access and then its tail every 2 s, while new rows arrive for every account. 200 is past the 100 places of one api process
// and is measured on the reader all the same, as the next size up.

// streamEvery is the handler's poll interval (internal/api/analytics_stream.go).
const streamEvery = 2 * time.Second

// liveRowsPerTenant are the rows each account gets every second while the streams run.
const liveRowsPerTenant = 10

// qLiveRows puts one block of rows of now into the log, liveRowsPerTenant for each account, as one insert of the hub would.
const qLiveRows = `INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, client_id, profile_id, qname_norm, qtype, action,
  decision_stage, ref_kind, decision_ref, protocol, source_country, ingest_seq, in_domains, ttl_days, ttl_months)
SELECT arrayElement({tenants:Array(UUID)}, 1 + intDiv(number, {per:UInt32})), now('UTC'), {base:UInt64} + number,
  arrayElement({eps:Array(UUID)}, 1 + intDiv(number, {per:UInt32})), toUUID('00000000-0000-0000-0000-000000000000'),
  toUUID('00000000-0000-0000-0000-000000000000'), 'live.example', 1, 'bypass', 'default', 'default', 'default', 'doh', 'IR',
  {base:UInt64} + number, 1, 30, 12
FROM numbers({per:UInt32} * length({tenants:Array(UUID)}))`

// liveRows inserts until the returned stop is called.
func (e *readEnv) liveRows(t *testing.T, lab *chLab) (stop func()) {
	t.Helper()
	conn := lab.connAs("migrator")
	var tenants, eps []string
	for _, tn := range e.tenants {
		tenants, eps = append(tenants, tn.id.String()), append(eps, tn.eps[0].String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		// Above every ingest_seq of the loaded rows, and rising: a tail follows (ingest_seq, row_id).
		base := uint64(1) << 40
		for ctx.Err() == nil {
			err := conn.Exec(ctx, qLiveRows, clickhouse.Named("tenants", tenants), clickhouse.Named("eps", eps),
				clickhouse.Named("per", uint32(liveRowsPerTenant)), clickhouse.Named("base", base))
			if err != nil && ctx.Err() == nil {
				t.Errorf("a live insert: %v", err)
				return
			}
			base += uint64(liveRowsPerTenant * len(tenants))
			time.Sleep(time.Second)
		}
	})
	return func() { cancel(); wg.Wait() }
}

// cpuUsec is the CPU time the ClickHouse container has used, from its cgroup (v2, or v1's nanoseconds).
func cpuUsec(t *testing.T, lab *chLab) uint64 {
	t.Helper()
	out := lab.shell("cat /sys/fs/cgroup/cpu.stat 2>/dev/null | grep '^usage_usec ' || echo ns $(cat /sys/fs/cgroup/cpuacct/cpuacct.usage)")
	f := strings.Fields(out)
	if len(f) != 2 {
		t.Fatalf("the CPU time of the container reads %q", out)
	}
	n, err := strconv.ParseUint(f[1], 10, 64)
	if err != nil {
		t.Fatalf("the CPU time of the container reads %q", out)
	}
	if f[0] == "ns" {
		n /= 1000
	}
	return n
}

// percentOfACore runs during and returns the container's CPU over that time, in percent of one core.
func percentOfACore(t *testing.T, lab *chLab, during func()) float64 {
	t.Helper()
	before, from := cpuUsec(t, lab), time.Now()
	during()
	used, took := cpuUsec(t, lab)-before, time.Since(from)
	return 100 * float64(used) / float64(took.Microseconds())
}

// streams runs each size of the shape and logs what the server did for it. A stream receives rows of its own account only, and a
// poll reads far less than a day of the account, because its range is the 15 minutes of 8.3.
//
// Mutations: a tail with no time bound reads the whole history of the account on every poll; a tail that loses its position repeats
// or misses rows; a poll that reaches another account's rows.
func (e *readEnv) streams(t *testing.T, lab *chLab) {
	t.Helper()
	stop := e.liveRows(t, lab)
	defer stop()
	// The server with the inserts alone, so that what the streams add is read from the difference.
	idle := percentOfACore(t, lab, func() {
		for end := time.Now().Add(e.shape.idleFor); time.Now().Before(end); {
			time.Sleep(200 * time.Millisecond)
		}
	})
	for _, n := range e.shape.streams {
		e.meter.reset()
		var polls, rows, skipped atomic.Int64
		var times latencies
		starved := atomic.Int64{}
		busy := percentOfACore(t, lab, func() {
			end := time.Now().Add(e.shape.streamFor)
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() {
					tn := e.tenants[i%len(e.tenants)]
					ctx := asRequest(context.Background(), "stream", "")
					// The streams start spread over one interval, as browsers that opened at different moments.
					next := time.Now().Add(time.Duration(i) * streamEvery / time.Duration(n))
					pos, started := analytics.StreamPos{}, false
					got := int64(0)
					for time.Now().Before(end) {
						if d := time.Until(next); d > 0 {
							time.Sleep(d)
						}
						next = next.Add(streamEvery)
						from := time.Now()
						acc, err := e.reader.LoadAccess(ctx, tn.id)
						var page []analytics.LogRow
						if err == nil {
							sc := e.reader.Open(ctx, tn.id, acc)
							if !started {
								pos, err = sc.TailHead(ctx)
								started = err == nil
							} else {
								page, pos, err = sc.Tail(ctx, analytics.LogQuery{}, pos, 200)
								polls.Add(1)
							}
						}
						switch {
						case errors.Is(err, admission.ErrAnalyticsBusy) || errors.Is(err, admission.ErrAnalyticsBudget):
							skipped.Add(1)
						case err != nil:
							t.Errorf("a stream: %v", err)
							return
						default:
							times.add(time.Since(from))
						}
						for _, r := range page {
							if !tn.hasEndpoint(r.EndpointID) {
								t.Errorf("a stream of account %v got a row of another", tn.id)
								return
							}
						}
						got += int64(len(page))
					}
					rows.Add(got)
					if got == 0 {
						starved.Add(1)
					}
				})
			}
			wg.Wait()
		})
		read, _ := e.meter.rowsRead("stream", "dns_raw")
		t.Logf("LOAD streams n=%d seconds=%.0f polls=%d rows=%d skipped=%d tail_read_rows_max=%d ch_cpu_percent=%.1f ch_idle_percent=%.1f %s",
			n, e.shape.streamFor.Seconds(), polls.Load(), rows.Load(), skipped.Load(), read, busy, idle, times.line())
		if starved.Load() > 0 {
			t.Errorf("%d of %d streams received no row", starved.Load(), n)
		}
		if want := int64(n) * int64(e.shape.streamFor/streamEvery-2); polls.Load()+skipped.Load() < want {
			t.Errorf("%d streams polled %d times in %s, want at least %d", n, polls.Load()+skipped.Load(), e.shape.streamFor, want)
		}
		if read >= uint64(e.shape.heavyPerDay) {
			t.Errorf("one poll read %d rows of dns_raw, a day of the heavy account: the tail is not bounded by its 15 minutes", read)
		}
	}
}
