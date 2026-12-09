package adminapi

import (
	"sort"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// P5 8.9: the admin Overview gains the spool of each node and the state of the ingest. None of it is about a tenant.

func TestIngestViewTakesTheWorseStateAndSumsTheBacklog(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if ingestView(nil) != nil {
		t.Fatal("no row must give no member: the page says 'not reported', never a made-up 'ok'")
	}
	rows := []store.IngestRow{
		{Stream: "counters", State: "delayed", NewestTS: at.Add(-time.Minute), BacklogBytes: 100, DiskFreePct: 40, UpdatedAt: at},
		{Stream: "logs", State: "ok", NewestTS: at, BacklogBytes: 23, DiskFreePct: 35, UpdatedAt: at.Add(-5 * time.Second)},
	}
	v := ingestView(rows)
	if v == nil || v.State != gen.IngestStatusState("delayed") || v.BacklogBytes != 123 {
		t.Fatalf("view %+v: want delayed and 123 bytes", v)
	}
	if v.NewestTs == nil || !v.NewestTs.Equal(at) || v.DiskFreePct == nil || *v.DiskFreePct != 35 || !v.ReportedAt.Equal(at) {
		t.Fatalf("view %+v: want the newest row, the lower disk percent and the latest report", v)
	}
	rows[1].State = "stopped"
	if v := ingestView(rows); v.State != gen.IngestStatusState("stopped") {
		t.Fatalf("a stopped stream beside a delayed one is stopped, got %s", v.State)
	}
	// An unknown disk figure (a negative number) and a stream with no row yet are left out, not shown as 0 percent.
	v = ingestView([]store.IngestRow{{Stream: "logs", State: "ok", DiskFreePct: -1, UpdatedAt: at}})
	if v.DiskFreePct != nil || v.NewestTs != nil {
		t.Fatalf("view %+v: an unknown disk percent and no newest row must be absent", v)
	}
}

func TestParseVersionInfoReadsTheSpool(t *testing.T) {
	vi := parseVersionInfo([]byte(`{"spool_bytes": 8192, "spool_dropped_rows": 50}`))
	if vi.spoolBytes == nil || *vi.spoolBytes != 8192 || vi.spoolDroppedRows == nil || *vi.spoolDroppedRows != 50 {
		t.Fatalf("spool %v %v, want 8192 and 50", vi.spoolBytes, vi.spoolDroppedRows)
	}
	// A value of another type, a negative one and one past 2^53 are left out, as every other field of the summary is.
	for _, raw := range []string{`{"spool_bytes":"big","spool_dropped_rows":-1}`, `{"spool_bytes":9007199254740992}`, `{"spool_bytes":1.5}`, `{}`} {
		if vi := parseVersionInfo([]byte(raw)); vi.spoolBytes != nil || vi.spoolDroppedRows != nil {
			t.Errorf("%s: spool %v %v, want none", raw, vi.spoolBytes, vi.spoolDroppedRows)
		}
	}
	vi = parseVersionInfo([]byte(`{"spool_bytes": 9007199254740991, "spool_dropped_rows": 0}`))
	if vi.spoolBytes == nil || *vi.spoolBytes != 9007199254740991 || vi.spoolDroppedRows == nil || *vi.spoolDroppedRows != 0 {
		t.Fatalf("the largest safe count and zero must be kept, got %v %v", vi.spoolBytes, vi.spoolDroppedRows)
	}
}

// TestOverviewShowsIngestAndSpoolAndNoTenant reads GET /overview over a real database: no state row gives no `ingest`; two rows give one
// figure; a node's spool comes from its version_info; and the member carries only its own keys.
func TestOverviewShowsIngestAndSpoolAndNoTenant(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.env.Exec(t, `DELETE FROM ctrlz.analytics_ingest_state`)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"spool_bytes": 4096, "spool_dropped_rows": 7}'::jsonb WHERE id = $1`, seedNode1)
	r.env.Exec(t, `UPDATE ctrlz.nodes SET version_info = '{"spool_bytes": "x"}'::jsonb WHERE id = $1`, seedNode2)

	var o struct {
		Nodes  []map[string]any `json:"nodes"`
		Ingest map[string]any   `json:"ingest"`
	}
	b.get("/overview").want(200, "").json(&o)
	if o.Ingest != nil {
		t.Fatalf("with no state row the overview must carry no ingest, got %v", o.Ingest)
	}
	spool := map[string][2]any{}
	for _, n := range o.Nodes {
		spool[n["id"].(string)] = [2]any{n["spool_bytes"], n["spool_dropped_rows"]}
	}
	if got := spool[seedNode1]; got[0] != 4096.0 || got[1] != 7.0 {
		t.Fatalf("node 1 spool %v, want 4096 and 7", got)
	}
	if got := spool[seedNode2]; got[0] != nil || got[1] != nil {
		t.Fatalf("node 2 reported nonsense and must show none, got %v", got)
	}

	r.env.Exec(t, `INSERT INTO ctrlz.analytics_ingest_state (stream, newest_ts, last_insert_at, backlog_bytes, state, disk_free_pct)
		VALUES ('logs', now() - interval '3 minutes', now(), 1000, 'ok', 62), ('counters', now() - interval '20 minutes', now() - interval '20 minutes', 500, 'delayed', 58)`)
	o.Ingest = nil
	b.get("/overview").want(200, "").json(&o)
	if o.Ingest["state"] != "delayed" || o.Ingest["backlog_bytes"] != 1500.0 || o.Ingest["disk_free_pct"] != 58.0 {
		t.Fatalf("ingest %v: want delayed, 1500 bytes and 58 percent", o.Ingest)
	}
	keys := make([]string, 0, len(o.Ingest))
	for k := range o.Ingest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"backlog_bytes", "disk_free_pct", "newest_ts", "reported_at", "state"}
	if len(keys) != len(want) {
		t.Fatalf("ingest keys %v, want exactly %v: nothing about a tenant belongs here", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("ingest keys %v, want exactly %v", keys, want)
		}
	}
}
