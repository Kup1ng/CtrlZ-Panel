package hubingest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"

	// Named, because the last element of the path is v2: a lint that cannot import the package then still knows what the name `clickhouse` is.
	clickhouse "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// CH is the ClickHouse sink: the native protocol as ctrlz_ingest, which holds INSERT on three tables and SELECT on system.disks and on the
// migration version table, and nothing else (3.4). It is the only code of the hub that talks to ClickHouse.
type CH struct {
	conn driver.Conn
	// stages is set by the load harness, to time the two halves of each insert (stages.go). Nil times nothing.
	stages *stageTimes
}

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
	s := streamCounters
	switch b.tbl {
	case tableRaw:
		q, s = insertRaw, streamLogs
	case tableCounts:
		q = insertCounts
	default:
		q = insertCats
	}
	from := c.stages.now()
	batch, err := c.conn.PrepareBatch(ctx, q)
	if err != nil {
		return err
	}
	if err := appendRows(batch, b); err != nil {
		_ = batch.Abort()
		return &dataError{err}
	}
	c.stages.add(s, stageAppend, from)
	from = c.stages.now()
	err = batch.Send()
	c.stages.add(s, stageSend, from)
	return err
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
				actionName(r.action), stageName(r.stage), refKindName(r.refKind), r.decisionRef, r.location,
				protocolName(r.protocol), netip.AddrFrom16(r.sourceIP), r.sourceCountry, r.sourceASN, r.answerCountry, r.asn, chain,
				r.configSeq, r.catalogVer, r.trafficCat, r.latencyUS, r.node, r.ingestSeq, r.inDomains, r.ttlDays, r.ttlMonths); err != nil {
				return err
			}
		}
	case tableCounts:
		for i := range b.counts {
			r := &b.counts[i]
			if err := batch.Append(r.tenant, time.Unix(r.ts, 0).UTC(), r.endpoint, r.client, r.profile, r.profile2, protocolName(r.protocol),
				actionName(r.action), refusalName(r.refusal), r.ttlMonths, r.queries); err != nil {
				return err
			}
		}
	default:
		for i := range b.cats {
			r := &b.cats[i]
			if err := batch.Append(r.tenant, time.Unix(r.bucket, 0).UTC(), r.endpoint, r.profile, r.profile2, actionName(r.action),
				r.trafficCat, r.ttlMonths, r.queries); err != nil {
				return err
			}
		}
	}
	return nil
}

// isDataCode says whether a server error code is about the block's own data (5.4): CANNOT_PARSE_TEXT, TYPE_MISMATCH, INCORRECT_DATA,
// TOO_LARGE_ARRAY_SIZE, TOO_LARGE_STRING_SIZE, SIZES_OF_COLUMNS_DOESNT_MATCH, VALUE_IS_OUT_OF_RANGE_OF_DATA_TYPE,
// CANNOT_INSERT_NULL_IN_ORDINARY_COLUMN and UNKNOWN_ELEMENT_OF_ENUM. A memory, time, concurrency or any other error is the server's and
// never costs a row.
func isDataCode(code int32) bool {
	switch code {
	case 6, 53, 117, 128, 131, 190, 321, 349, 691:
		return true
	}
	return false
}

// IsDataError says whether err is one of those, or one of the driver's encoder.
func (c *CH) IsDataError(err error) bool {
	var de *dataError
	if errors.As(err, &de) {
		return true
	}
	var ex *clickhouse.Exception
	return errors.As(err, &ex) && isDataCode(ex.Code)
}

// DiskFreePct is the lowest free percent of the disks (5.4). The hub's user may read system.disks and nothing else of system.
func (c *CH) DiskFreePct(ctx context.Context) (int, error) {
	var pct float64
	if err := c.conn.QueryRow(ctx, "SELECT min(100 * free_space / total_space) FROM system.disks WHERE total_space > 0").Scan(&pct); err != nil {
		return 0, err
	}
	return int(pct), nil
}

// SchemaVersion is the highest ClickHouse migration applied (finding A1-r3-3). A server that has no version table yet (and, before the
// migrator has made ctrlz_meta, no such database either) is version 0: that is the migrator's business and not a failure of ClickHouse.
// A hub user that may not read the table is an error, and the writer waits.
func (c *CH) SchemaVersion(ctx context.Context) (int64, error) {
	var v int64
	if err := c.conn.QueryRow(ctx, "SELECT max(version_id) FROM ctrlz_meta.schema_migrations WHERE is_applied = 1").Scan(&v); err != nil {
		if isNotMigratedYet(err) {
			return 0, nil
		}
		return 0, err
	}
	return v, nil
}

// isNotMigratedYet says the server has no version table because nothing has been migrated: UNKNOWN_TABLE (60), or UNKNOWN_DATABASE (81)
// while ctrlz_meta itself is not made. The exception code is read and not the text, which a server may word as it likes.
func isNotMigratedYet(err error) bool {
	var ex *clickhouse.Exception
	return errors.As(err, &ex) && (ex.Code == chCodeUnknownTable || ex.Code == chCodeUnknownDB)
}

// chName is the symbolic name of a ClickHouse exception code, from the short list of codes this hub meets. The native protocol sends the
// number only (the driver fills CodeName over HTTP alone), and a closed set is what a log line may carry.
type chName string

const (
	chNone         chName = "NONE" // not an exception of the server
	chOther        chName = "OTHER"
	chAuthFailed   chName = "AUTHENTICATION_FAILED"
	chAccessDenied chName = "ACCESS_DENIED"
	chUnknownTable chName = "UNKNOWN_TABLE"
	chUnknownDB    chName = "UNKNOWN_DATABASE"
	chMemory       chName = "MEMORY_LIMIT_EXCEEDED"
	chTimeout      chName = "TIMEOUT_EXCEEDED"
	chTooManyQ     chName = "TOO_MANY_SIMULTANEOUS_QUERIES"
	chReadonly     chName = "READONLY"
	chTooManyParts chName = "TOO_MANY_PARTS"
)

func (n chName) Valid() bool {
	switch n {
	case chNone, chOther, chAuthFailed, chAccessDenied, chUnknownTable, chUnknownDB, chMemory, chTimeout, chTooManyQ, chReadonly, chTooManyParts:
		return true
	}
	return false
}

const (
	chCodeUnknownTable = 60
	chCodeUnknownDB    = 81
)

// chNameOf is a function and not a map var so that the package holds no mutable state (lint TestNoPackageLevelMutableState). A code
// outside the list is OTHER.
func chNameOf(code int32) chName {
	switch code {
	case 516:
		return chAuthFailed
	case 497:
		return chAccessDenied
	case chCodeUnknownTable:
		return chUnknownTable
	case chCodeUnknownDB:
		return chUnknownDB
	case 241:
		return chMemory
	case 159:
		return chTimeout
	case 202:
		return chTooManyQ
	case 164:
		return chReadonly
	case 252:
		return chTooManyParts
	}
	return chOther
}

// faultOf says what a failed call was, for a log line: the class, and for an exception of the server its code and name. It never returns
// the error text.
func faultOf(err error) (class logattr.ErrClass, code int, name chName) {
	var ex *clickhouse.Exception
	if errors.As(err, &ex) {
		return logattr.ErrOther, int(ex.Code), chNameOf(ex.Code)
	}
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return logattr.ErrTimeout, 0, chNone
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne):
		return logattr.ErrConnection, 0, chNone
	case errors.Is(err, errSchemaBehind):
		return logattr.ErrRetry, 0, chNone
	}
	return logattr.ErrOther, 0, chNone
}

// errSchemaBehind is the answer of a ClickHouse whose migrations have not reached SchemaVersionNeeded yet.
var errSchemaBehind = errors.New("schema behind")
