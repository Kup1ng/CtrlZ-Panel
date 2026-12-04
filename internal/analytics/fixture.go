package analytics

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
)

// The fixture loader of P5 B3: it fills the ClickHouse tables the way the hub's writer does (5.4), so the reader, the routes
// and the pages can be tested before the hub writes anything. Raw rows go to dns_raw, whose materialized views feed the
// rollups of raw rows; the counters of those rows go to counts_5m (whose view feeds agg_counts) and agg_category. It is a
// loader and not a generator of load: the load test of 11.6 has its own.
//
// It inserts as the hub's user (`ctrlz_ingest`), the one that may write these tables, so a test that loads with another user
// finds the grants wrong before it finds a reader bug.

// FixtureRow is a row of dns_raw as the hub would store it.
type FixtureRow struct {
	Tenant uuid.UUID
	LogRow
	NodeID     uuid.UUID
	TTLDays    uint8
	TTLMonths  uint8
	InDomains  bool
	SourceIPv6 net.IP // 16 bytes; nil is the unspecified address
}

// FixtureCounter is a row of counts_5m.
type FixtureCounter struct {
	Tenant                                      uuid.UUID
	TS                                          time.Time
	EndpointID, ClientID, ProfileID, Profile2ID uuid.UUID
	Protocol, Action, Refusal                   string
	TTLMonths                                   uint8
	Queries                                     uint64
}

// FixtureCategory is a row of agg_category.
type FixtureCategory struct {
	Tenant                            uuid.UUID
	Bucket                            time.Time
	EndpointID, ProfileID, Profile2ID uuid.UUID
	Action                            string
	TrafficCat                        uint16
	TTLMonths                         uint8
	Queries                           uint64
}

// Fixture is everything one load writes.
type Fixture struct {
	Rows       []FixtureRow
	Counters   []FixtureCounter
	Categories []FixtureCategory
}

// DeriveCounters adds the counters the node would have sent for the rows: one counter per (5 minutes, Endpoint, client,
// profiles, protocol, action) and one category counter per (30 minutes, Endpoint, profiles, action, category). A Full
// Endpoint sends both the rows and the counters, so with these the coverage share of 6.5 is 1.
func (f *Fixture) DeriveCounters() {
	type ck struct {
		t              uuid.UUID
		ts             int64
		ep, cl, p1, p2 uuid.UUID
		proto, action  string
	}
	type gk struct {
		t          uuid.UUID
		ts         int64
		ep, p1, p2 uuid.UUID
		action     string
		cat        uint16
	}
	counters := map[ck]*FixtureCounter{}
	cats := map[gk]*FixtureCategory{}
	var corder []ck
	var gorder []gk
	for _, r := range f.Rows {
		ts := r.TS.UTC().Truncate(5 * time.Minute)
		k := ck{r.Tenant, ts.Unix(), r.EndpointID, r.ClientID, r.ProfileID, r.Profile2ID, r.Protocol, r.Action}
		if counters[k] == nil {
			counters[k] = &FixtureCounter{Tenant: r.Tenant, TS: ts, EndpointID: r.EndpointID, ClientID: r.ClientID, ProfileID: r.ProfileID,
				Profile2ID: r.Profile2ID, Protocol: r.Protocol, Action: r.Action, Refusal: "none", TTLMonths: r.TTLMonths}
			corder = append(corder, k)
		}
		counters[k].Queries++
		b := r.TS.UTC().Truncate(30 * time.Minute)
		g := gk{r.Tenant, b.Unix(), r.EndpointID, r.ProfileID, r.Profile2ID, r.Action, r.TrafficCat}
		if cats[g] == nil {
			cats[g] = &FixtureCategory{Tenant: r.Tenant, Bucket: b, EndpointID: r.EndpointID, ProfileID: r.ProfileID, Profile2ID: r.Profile2ID,
				Action: r.Action, TrafficCat: r.TrafficCat, TTLMonths: r.TTLMonths}
			gorder = append(gorder, g)
		}
		cats[g].Queries++
	}
	for _, k := range corder {
		f.Counters = append(f.Counters, *counters[k])
	}
	for _, k := range gorder {
		f.Categories = append(f.Categories, *cats[k])
	}
}

const (
	insertRaw = "INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, client_id, profile_id, profile2_id, schedule_window_id, qname_norm, qtype, rcode, " +
		"action, decision_stage, ref_kind, decision_ref, location, protocol, source_ip, source_country, source_asn, answer_country, asn, cname_chain, " +
		"config_seq, catalog_version, traffic_cat, latency_us, node_id, ingest_seq, in_domains, ttl_days, ttl_months)"
	insertCounts = "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, client_id, profile_id, profile2_id, protocol, action, refusal, ttl_months, queries)"
	insertCats   = "INSERT INTO ctrlz.agg_category (tenant_id, bucket, endpoint_id, profile_id, profile2_id, action, traffic_cat, ttl_months, queries)"
)

// LoadFixture writes the fixture with a connection of `ctrlz_ingest`. Each table is one insert, so a load is a few parts.
func LoadFixture(ctx context.Context, conn driver.Conn, f Fixture) error {
	if conn == nil {
		return errors.New("analytics: LoadFixture needs a connection")
	}
	if len(f.Rows) > 0 {
		b, err := conn.PrepareBatch(ctx, insertRaw)
		if err != nil {
			return errors.New("analytics: prepare the raw insert: " + classOf(err))
		}
		for _, r := range f.Rows {
			ip := r.SourceIPv6
			if ip == nil {
				ip = net.IPv6unspecified
			}
			chain := r.CNAMEChain
			if chain == nil {
				chain = []string{}
			}
			in := uint8(0)
			if r.InDomains {
				in = 1
			}
			if err := b.Append(r.Tenant, r.TS.UTC(), r.RowID, r.EndpointID, r.ClientID, r.ProfileID, r.Profile2ID, r.ScheduleWindowID, r.Qname,
				r.QType, r.RCode, r.Action, r.DecisionStage, r.RefKind, r.DecisionRef, r.Location, r.Protocol, ip, r.SourceCountry, r.SourceASN,
				r.AnswerCountry, r.ASN, chain, r.ConfigSeq, r.CatalogVersion, r.TrafficCat, r.LatencyUS, r.NodeID, r.IngestSeq, in,
				r.TTLDays, r.TTLMonths); err != nil {
				return errors.New("analytics: append a raw row: " + classOf(err))
			}
		}
		if err := b.Send(); err != nil {
			return errors.New("analytics: send the raw rows: " + classOf(err))
		}
	}
	if len(f.Counters) > 0 {
		b, err := conn.PrepareBatch(ctx, insertCounts)
		if err != nil {
			return errors.New("analytics: prepare the counter insert: " + classOf(err))
		}
		for _, c := range f.Counters {
			if err := b.Append(c.Tenant, c.TS.UTC(), c.EndpointID, c.ClientID, c.ProfileID, c.Profile2ID, c.Protocol, c.Action, c.Refusal, c.TTLMonths, c.Queries); err != nil {
				return errors.New("analytics: append a counter: " + classOf(err))
			}
		}
		if err := b.Send(); err != nil {
			return errors.New("analytics: send the counters: " + classOf(err))
		}
	}
	if len(f.Categories) > 0 {
		b, err := conn.PrepareBatch(ctx, insertCats)
		if err != nil {
			return errors.New("analytics: prepare the category insert: " + classOf(err))
		}
		for _, c := range f.Categories {
			if err := b.Append(c.Tenant, c.Bucket.UTC(), c.EndpointID, c.ProfileID, c.Profile2ID, c.Action, c.TrafficCat, c.TTLMonths, c.Queries); err != nil {
				return errors.New("analytics: append a category: " + classOf(err))
			}
		}
		if err := b.Send(); err != nil {
			return errors.New("analytics: send the categories: " + classOf(err))
		}
	}
	return nil
}

// RowSpec describes a run of generated rows of one Endpoint. The names, the client hashes and the filter ids are the same for
// every tenant, which is what makes a two-tenant test mean something: a query that forgets the tenant line sees the other
// tenant's rows under the very names it asked for.
type RowSpec struct {
	Tenant, Endpoint, Profile uuid.UUID
	// Clients are the ClientHash values the rows rotate through; empty gives rows with no client.
	Clients []uuid.UUID
	Start   time.Time
	Every   time.Duration // between two rows, 10 s when zero
	N       int
	// First is the row id of the first row, so two runs of one tenant never share one.
	First uint64
}

// FixtureNames are the names the generated rows rotate through.
func FixtureNames() []string {
	return []string{"ads.example", "cdn.example", "mail.example", "news.example", "shop.example", "track.example", "video.example", "www.example"}
}

// GenerateRows makes the rows of a spec, deterministically: row i has the name, action, protocol and client of its place in
// the rotations, a decision that follows its action, and the countries of its place. At most half are blocked, by the filter 7
// or the rule `rule:...` of the Endpoint's profile.
func GenerateRows(s RowSpec) []FixtureRow {
	every := s.Every
	if every <= 0 {
		every = 10 * time.Second
	}
	protos := []string{"udp", "doh", "dot", "doq", "tcp", "doh3"}
	acts := []string{"block", "bypass", "bypass", "redirect", "bypass", "block"}
	names := FixtureNames()
	ccs := []string{"IR", "DE", "US", "NL"}
	out := make([]FixtureRow, 0, s.N)
	for i := 0; i < s.N; i++ {
		act := acts[i%len(acts)]
		var client uuid.UUID
		if len(s.Clients) > 0 {
			client = s.Clients[i%len(s.Clients)]
		}
		stage, kind, ref, cat := "default", "default", "default", uint16(0)
		switch act {
		case "block":
			stage, kind, ref, cat = "filter", "filter", "filter:7", 7
			if i%12 == 0 {
				stage, kind, ref, cat = "filter", "filter", "filter:14", CatMalware
			}
		case "redirect":
			stage, kind, ref = "service", "service", "service:3"
			cat = 101
		}
		out = append(out, FixtureRow{
			Tenant: s.Tenant, NodeID: uuid.MustParse("00000000-0000-0000-0000-00000000000a"),
			TTLDays: 30, TTLMonths: 12, InDomains: i%5 != 4,
			LogRow: LogRow{
				TS: s.Start.UTC().Add(time.Duration(i) * every), RowID: s.First + uint64(i) + 1, EndpointID: s.Endpoint, ClientID: client,
				ProfileID: s.Profile, Qname: names[i%len(names)], QType: 1, RCode: 0,
				Action: act, DecisionStage: stage, RefKind: kind, DecisionRef: ref, Location: 0, Protocol: protos[i%len(protos)],
				SourceCountry: "IR", SourceASN: 44244, AnswerCountry: ccs[i%len(ccs)], ASN: 13335 + uint32(i%3),
				ConfigSeq: 1, CatalogVersion: 1, TrafficCat: cat, LatencyUS: 1500, IngestSeq: s.First/100 + uint64(i/100) + 1,
			},
		})
	}
	return out
}
