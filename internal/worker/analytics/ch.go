package analytics

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"time"

	clickhouse "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Connect opens the janitor's connection as the ClickHouse user ctrlz_janitor. Nothing is dialled until the first statement, so a
// ClickHouse that is down at start stops nothing (3.4): the night that finds it unreachable fails and tries again.
func Connect(addr, user, password string, tlsCfg *tls.Config) (CH, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{addr},
		Auth: clickhouse.Auth{Database: "default", Username: user, Password: strings.TrimSpace(password)},
		TLS:  tlsCfg,
		// No setting of the connection's own: the profile of the user holds lightweight_deletes_sync (3.4).
		DialTimeout:     5 * time.Second,
		MaxOpenConns:    2,
		MaxIdleConns:    1,
		ConnMaxLifetime: 30 * time.Minute,
	})
	if err != nil {
		// The driver's text can repeat the address and the user; only the fact is kept.
		return nil, errors.New("worker analytics: open ClickHouse")
	}
	return chConn{conn: conn}, nil
}

type chConn struct{ conn driver.Conn }

func (c chConn) Exec(ctx context.Context, query string, args ...any) error {
	return classify(c.conn.Exec(ctx, query, args...))
}

// ErrRefused is the server's own answer that it did not take a statement. Every other failure of Exec leaves that open: the
// connection can drop after the server has stored a mutation.
var ErrRefused = errors.New("worker analytics: ClickHouse refused the statement")

// classify keeps the fact of a failure and not the driver's text, which can hold a statement with a tenant id in it.
func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	}
	var ex *clickhouse.Exception
	if errors.As(err, &ex) {
		return ErrRefused
	}
	return errors.New("worker analytics: ClickHouse is unavailable")
}

const qMutations = `SELECT count(), countIf(latest_fail_reason != '') FROM system.mutations WHERE database = 'ctrlz' AND table = {t:String} AND is_done = 0`

func (c chConn) Mutations(ctx context.Context, table string) (int, bool, error) {
	rows, err := c.conn.Query(ctx, qMutations, clickhouse.Named("t", table))
	if err != nil {
		return 0, false, classify(err)
	}
	defer rows.Close()
	var pending, failing uint64
	if rows.Next() {
		if err := rows.Scan(&pending, &failing); err != nil {
			return 0, false, classify(err)
		}
	}
	return int(pending), failing > 0, classify(rows.Err())
}

// qMaskedParts groups the active parts of the aggregate tables by partition and keeps the partitions that hold a delete mask. The TTL
// end is the latest delete-TTL of the parts, the zero date when the server has none for a part.
const qMaskedParts = `SELECT table, partition_id, sum(bytes_on_disk), min(min_time), max(delete_ttl_info_max), minIf(modification_time, has_lightweight_delete)
FROM system.parts WHERE database = 'ctrlz' AND active AND table IN ('agg_counts', 'agg_category', 'agg_reason', 'agg_geo', 'agg_domain')
GROUP BY table, partition_id HAVING countIf(has_lightweight_delete) > 0`

func (c chConn) MaskedParts(ctx context.Context) ([]Part, error) {
	rows, err := c.conn.Query(ctx, qMaskedParts)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	var out []Part
	for rows.Next() {
		var p Part
		var minT, ttl, mod time.Time
		if err := rows.Scan(&p.Table, &p.PartitionID, &p.Bytes, &minT, &ttl, &mod); err != nil {
			return nil, classify(err)
		}
		p.MinTime, p.MaskedModified = minT, mod
		// A part with no delete TTL reads as the epoch.
		if ttl.Unix() > 86400 {
			p.TTLEnd = ttl
		}
		out = append(out, p)
	}
	return out, classify(rows.Err())
}

const qDisk = `SELECT free_space, total_space FROM system.disks WHERE name = 'default'`

func (c chConn) Disk(ctx context.Context) (Disk, error) {
	rows, err := c.conn.Query(ctx, qDisk)
	if err != nil {
		return Disk{}, classify(err)
	}
	defer rows.Close()
	var d Disk
	if rows.Next() {
		if err := rows.Scan(&d.Free, &d.Total); err != nil {
			return Disk{}, classify(err)
		}
	}
	return d, classify(rows.Err())
}
