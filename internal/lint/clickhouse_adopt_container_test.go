package lint_test

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	chmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/clickhouse"
)

// `ctrlz adopt` shares ClickHouse's data between the panel that is there and the release, and undoes nothing on a way back. So a
// migration that check lets above the live version (adoptCHExpand) has to leave the old panel working over the data: this is that
// proof for 0004. The panel of 09ed8b57 has migrations 1 to 3, and its hub inserts the columns below.
//
// Mutation: a migration of the list that changes a column or a table the old inserts and reads use, or that the old runner of
// `migrate-analytics` refuses because it does not know the version.
func TestClickHouseAdoptExpandOnOldData(t *testing.T) {
	lab := newClickHouseLab(t)
	files := map[string][]byte{}
	pw := map[string]string{}
	for _, u := range chUserNames {
		pw[u] = "Pw" + uuid.NewString() + "-" + u
		files[u] = []byte(pw[u] + "\n")
	}
	name := lab.runWith(files, false, true)
	for _, u := range chUserNames {
		lab.wantReady(name, "ctrlz_"+u, pw[u])
	}
	addr := lab.nativeAddr(name)
	mig := chConn(t, addr, "ctrlz_migrator", pw["migrator"])
	ing := chConn(t, addr, "ctrlz_ingest", pw["ingest"])
	api := chConn(t, addr, "ctrlz_api", pw["api"])

	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: secret.New(pw["migrator"])})
	defer func() { _ = mdb.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if n, err := migrate.UpAnalyticsTo(ctx, mdb, 3); err != nil || n != 3 {
		t.Fatalf("the live data: %d migrations (%v), want 3", n, err)
	}

	tenA, tenB := uuid.New(), uuid.New()
	now := time.Now().UTC().Truncate(time.Second)
	row := uint64(0)
	insert := func(tenant uuid.UUID, rows int) {
		t.Helper()
		b, err := ing.PrepareBatch(ctx, "INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, qname_norm, qtype, rcode, action, decision_stage, ref_kind, decision_ref, protocol, source_country, answer_country, asn, traffic_cat, in_domains, ttl_days, ttl_months)")
		if err != nil {
			t.Fatalf("prepare: %v", err)
		}
		for range rows {
			row++
			if err := b.Append(tenant, now, row, uuid.MustParse("00000000-0000-0000-0000-0000000000e1"), "same.example", uint16(1), uint16(0),
				"block", "filter", "rule", "rule:7", "doh", "DE", "US", uint32(13335), uint16(5), uint8(1), uint8(30), uint8(12)); err != nil {
				t.Fatalf("append: %v", err)
			}
		}
		if err := b.Send(); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	// What the old stack wrote before the night, and what migration 0004 then finds.
	insert(tenA, 3)
	insert(tenB, 2)
	if n, err := migrate.UpAnalyticsTo(ctx, mdb, 4); err != nil || n != 1 {
		t.Fatalf("the window's migrate-analytics: %d migrations (%v), want 1", n, err)
	}

	// The way back starts the old image's `migrate-analytics`: a runner that knows 1 to 3, over data at 4.
	old := fstest.MapFS{}
	entries, err := fs.ReadDir(chmigrations.Migrations, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if v, _, _ := strings.Cut(e.Name(), "_"); v <= "0003" {
			b, err := fs.ReadFile(chmigrations.Migrations, e.Name())
			if err != nil {
				t.Fatal(err)
			}
			old[e.Name()] = &fstest.MapFile{Data: b}
		}
	}
	if len(old) != 3 {
		t.Fatalf("the old panel has 3 migrations, this run took %d", len(old))
	}
	if err := migrate.EnsureAnalyticsAccess(ctx, mdb); err != nil {
		t.Fatalf("the access statements: %v", err)
	}
	runner, err := goose.NewProvider(goose.DialectClickHouse, mdb, old, goose.WithTableName(migrate.AnalyticsVersionTable))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := runner.Up(ctx); err != nil || len(res) != 0 {
		t.Fatalf("the old migrate-analytics over data at 4: %d applied, %v", len(res), err)
	}

	// The old stack serves again: its inserts fill the rollups as before, and each tenant reads its own.
	insert(tenA, 1)
	insert(tenB, 4)
	for tenant, rows := range map[uuid.UUID]uint64{tenA: 4, tenB: 6} {
		for what, q := range map[string]string{
			"dns_raw":              "SELECT count() FROM ctrlz.dns_raw",
			"agg_reason":           "SELECT sum(queries) FROM ctrlz.agg_reason WHERE decision_ref = 'rule:7'",
			"agg_geo (source)":     "SELECT sum(queries) FROM ctrlz.agg_geo WHERE dir = 'src' AND country = 'DE'",
			"agg_geo (answer)":     "SELECT sum(queries) FROM ctrlz.agg_geo WHERE dir = 'dst' AND country = 'US' AND asn = 13335",
			"agg_domain":           "SELECT sum(queries) FROM ctrlz.agg_domain WHERE name = 'same.example'",
			"agg_domain (tenants)": fmt.Sprintf("SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = toUUID('%s')", tenant),
		} {
			read, done := chTenantCtx(tenant, "k-"+tenant.String(), 0, clickhouse.Settings{})
			if got := chCount(t, api, read, q); got != rows {
				t.Errorf("%s of a tenant with %d rows reads %d", what, rows, got)
			}
			done()
		}
	}
	if got := chCount(t, mig, ctx, "SELECT sum(queries) FROM ctrlz.agg_domain"); got != 10 {
		t.Errorf("agg_domain holds %d queries of 10", got)
	}
}
