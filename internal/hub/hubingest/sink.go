package hubingest

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// CH is the ClickHouse sink: the native protocol as ctrlz_ingest, which holds INSERT on three tables and SELECT on system.disks and on the
// migration version table, and nothing else (3.4). It is the only code of the hub that talks to ClickHouse.
type CH struct{ conn driver.Conn }

// OpenCH opens the connection. Nothing is dialled until the first statement, so a ClickHouse that is down stops no login, failover or
// revocation: the writer retries and the batches wait in the WAL (3.4).
func OpenCH(addr, user, password string) (*CH, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{addr}, Auth: clickhouse.Auth{Database: "default", Username: user, Password: password},
		DialTimeout: 5 * time.Second, ReadTimeout: 5 * time.Minute, MaxOpenConns: 2, MaxIdleConns: 1, ConnMaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		return nil, err
	}
	return &CH{conn: conn}, nil
}

// Close closes the connection.
func (c *CH) Close() error { return c.conn.Close() }

// The column lists are written out so that an added column cannot shift the values: a test ties each list to the CREATE TABLE of the
// migrations.
const (
	insertRaw = "INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, client_id, profile_id, profile2_id, schedule_window_id, qname_norm, qtype, rcode, " +
		"action, decision_stage, ref_kind, decision_ref, location, protocol, source_ip, source_country, source_asn, answer_country, asn, cname_chain, " +
		"config_seq, catalog_version, traffic_cat, latency_us, node_id, ingest_seq, in_domains, ttl_days, ttl_months)"
	insertCounts = "INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, client_id, profile_id, profile2_id, protocol, action, refusal, ttl_months, queries)"
	insertCats   = "INSERT INTO ctrlz.agg_category (tenant_id, bucket, endpoint_id, profile_id, profile2_id, action, traffic_cat, ttl_months, queries)"
)

// Insert writes one block as one INSERT (5.4 step 3): not asynchronous, deduplicated by the token, in the views too. One block is one part
// of its table, so it becomes visible at once and in the order of seq.
func (c *CH) Insert(ctx context.Context, b *block, token string) error {
	ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{
		"async_insert":       0,
		"deduplicate_insert": "enable",
		"deduplicate_blocks_in_dependent_materialized_views": 1,
		"insert_deduplication_token":                         token,
	}))
	var q string
	switch b.tbl {
	case tableRaw:
		q = insertRaw
	case tableCounts:
		q = insertCounts
	default:
		q = insertCats
	}
	batch, err := c.conn.PrepareBatch(ctx, q)
	if err != nil {
		return err
	}
	if err := appendRows(batch, b); err != nil {
		_ = batch.Abort()
		return &dataError{err}
	}
	return batch.Send()
}

// dataError marks an error of the driver's encoder: the block holds something the column cannot take.
type dataError struct{ error }

func (e *dataError) Unwrap() error { return e.error }

func appendRows(batch driver.Batch, b *block) error {
	switch b.tbl {
	case tableRaw:
		for i := range b.raw {
			r := &b.raw[i]
			chain := r.chain
			if chain == nil {
				chain = []string{}
			}
			if err := batch.Append(r.tenant, time.Unix(r.ts, 0).UTC(), r.rowID, r.endpoint, r.client, r.profile, r.profile2, r.window, r.qname, r.qtype, r.rcode,
				name(actionNames[:], r.action), name(stageNames[:], r.stage), name(refKindNames[:], r.refKind), r.decisionRef, r.location,
				name(protocolNames[:], r.protocol), ipOrUnspecified(r.sourceIP), r.sourceCountry, r.sourceASN, r.answerCountry, r.asn, chain,
				r.configSeq, r.catalogVer, r.trafficCat, r.latencyUS, r.node, r.ingestSeq, r.inDomains, r.ttlDays, r.ttlMonths); err != nil {
				return err
			}
		}
	case tableCounts:
		for i := range b.counts {
			r := &b.counts[i]
			if err := batch.Append(r.tenant, time.Unix(r.ts, 0).UTC(), r.endpoint, r.client, r.profile, r.profile2, name(protocolNames[:], r.protocol),
				name(actionNames[:], r.action), name(refusalNames[:], r.refusal), r.ttlMonths, r.queries); err != nil {
				return err
			}
		}
	default:
		for i := range b.cats {
			r := &b.cats[i]
			if err := batch.Append(r.tenant, time.Unix(r.bucket, 0).UTC(), r.endpoint, r.profile, r.profile2, name(actionNames[:], r.action),
				r.trafficCat, r.ttlMonths, r.queries); err != nil {
				return err
			}
		}
	}
	return nil
}

// dataCodes are the server's errors about the block's own data (5.4): CANNOT_PARSE_TEXT, TYPE_MISMATCH, INCORRECT_DATA,
// TOO_LARGE_ARRAY_SIZE, TOO_LARGE_STRING_SIZE, SIZES_OF_COLUMNS_DOESNT_MATCH, VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE,
// CANNOT_INSERT_NULL_IN_ORDINARY_COLUMN and UNKNOWN_ELEMENT_OF_ENUM. A memory, time, concurrency or any other error is the server's and
// never costs a row.
var dataCodes = map[int32]bool{6: true, 53: true, 117: true, 128: true, 131: true, 190: true, 321: true, 349: true, 691: true}

// IsDataError says whether err is one of those, or one of the driver's encoder.
func (c *CH) IsDataError(err error) bool {
	var de *dataError
	if errors.As(err, &de) {
		return true
	}
	var ex *clickhouse.Exception
	return errors.As(err, &ex) && dataCodes[ex.Code]
}

// DiskFreePct is the lowest free percent of the disks (5.4). The hub's user may read system.disks and nothing else of system.
func (c *CH) DiskFreePct(ctx context.Context) (int, error) {
	var pct float64
	if err := c.conn.QueryRow(ctx, "SELECT min(100 * free_space / total_space) FROM system.disks WHERE total_space > 0").Scan(&pct); err != nil {
		return 0, err
	}
	return int(pct), nil
}

// SchemaVersion is the highest ClickHouse migration applied (finding A1-r3-3). A server that has no version table yet, or a hub user
// that may not read it, is an error and the writer waits.
func (c *CH) SchemaVersion(ctx context.Context) (int64, error) {
	var v int64
	if err := c.conn.QueryRow(ctx, "SELECT max(version_id) FROM ctrlz_meta.schema_migrations WHERE is_applied = 1").Scan(&v); err != nil {
		if strings.Contains(err.Error(), "UNKNOWN_TABLE") {
			return 0, nil
		}
		return 0, err
	}
	return v, nil
}

// ipOrUnspecified is the value of an IPv6 column for a row with no source address: ::, which is what the column holds for none.
func ipOrUnspecified(a netip.Addr) netip.Addr {
	if !a.IsValid() {
		return netip.IPv6Unspecified()
	}
	return a
}
