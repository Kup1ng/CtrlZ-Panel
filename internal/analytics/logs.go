package analytics

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
)

// LogRow is a row of the log as the API shows it: every column of dns_raw except tenant_id, node_id and the two TTL columns,
// and the names (8.2). IngestSeq is the Real-Time cursor and not part of the API row.
type LogRow struct {
	TS               time.Time
	RowID            uint64
	EndpointID       uuid.UUID
	ClientID         uuid.UUID // a ClientHash; the client row is ClientLabel's
	ProfileID        uuid.UUID
	Profile2ID       uuid.UUID
	ScheduleWindowID uuid.UUID
	Qname            string
	QType, RCode     uint16
	Action           string
	DecisionStage    string
	RefKind          string
	DecisionRef      string
	Location         uint16
	Protocol         string
	SourceIP         net.IP
	// SourceIPText is SourceIP as text, made where the row is read, so that no other package has to take an address apart to show it.
	SourceIPText   string
	SourceCountry  string
	SourceASN      uint32
	AnswerCountry  string
	ASN            uint32
	CNAMEChain     []string
	ConfigSeq      uint64
	CatalogVersion uint64
	TrafficCat     uint16
	LatencyUS      uint32
	IngestSeq      uint64

	// The names, from Postgres under row level security. A Deleted flag says the id has no row any more; an empty id has no
	// name and no flag.
	EndpointName    string
	EndpointDeleted bool
	ClientLabel     string
	ClientDeleted   bool
	ProfileName     string
	ProfileDeleted  bool
	Profile2Name    string
	Profile2Deleted bool
	// ReasonName is the catalog's name of the filter or the service that decided, when the reader has a catalog.
	ReasonName string
}

func scanLogRow(r driver.Rows) (LogRow, error) {
	var x LogRow
	var ts uint32
	err := r.Scan(&ts, &x.RowID, &x.EndpointID, &x.ClientID, &x.ProfileID, &x.Profile2ID, &x.ScheduleWindowID, &x.Qname, &x.QType, &x.RCode,
		&x.Action, &x.DecisionStage, &x.RefKind, &x.DecisionRef, &x.Location, &x.Protocol, &x.SourceIP, &x.SourceCountry, &x.SourceASN,
		&x.AnswerCountry, &x.ASN, &x.CNAMEChain, &x.ConfigSeq, &x.CatalogVersion, &x.TrafficCat, &x.LatencyUS, &x.IngestSeq)
	x.TS = time.Unix(int64(ts), 0).UTC()
	if v4 := x.SourceIP.To4(); v4 != nil {
		x.SourceIP = v4
	}
	if len(x.SourceIP) > 0 {
		x.SourceIPText = x.SourceIP.String()
	}
	return x, err
}

// LogPage is the answer of GET /analytics/logs.
type LogPage struct {
	Rows []LogRow
	// Next is the cursor of the following page, empty on the last one.
	Next     string
	Coverage Coverage
}

// clientSel is one client of a log filter: the rows of its Endpoint that carry one of its hashes. The hash alone is the label's
// (the same label on two Endpoints has the same hash), so the Endpoint is part of the selection.
type clientSel struct {
	Endpoint uuid.UUID
	Hashes   []uuid.UUID
}

// logClients first judges the Endpoint and profile ids of the query (known), then resolves its client filter: each id of a clients row becomes the ClientHash of its label on its
// own Endpoint, and the client `default` also takes that Endpoint's rows with no label.
func (s *Scope) logClients(c *call, q LogQuery) ([]clientSel, error) {
	if err := s.known(c, q.EndpointIDs, q.ProfileIDs, nil); err != nil {
		return nil, err
	}
	ids := q.ClientIDs
	if len(ids) == 0 {
		return nil, nil
	}
	pctx, release, err := c.pg()
	if err != nil {
		return nil, err
	}
	defer release()
	m, err := s.r.dir.ClientsByID(pctx, s.tenant, ids)
	if err != nil {
		return nil, c.ctxError(err)
	}
	var sels []clientSel
	for _, id := range ids {
		ref, ok := m[id]
		if !ok {
			return nil, ErrNotFound
		}
		sel := clientSel{Endpoint: ref.EndpointID, Hashes: []uuid.UUID{ref.Hash}}
		if ref.Label == defaultLabel {
			sel.Hashes = append(sel.Hashes, uuid.Nil)
		}
		sels = append(sels, sel)
	}
	return sels, nil
}

// coverageScope is the filters of a log query the coverage can use: one Endpoint, when exactly one is named.
func coverageScope(q LogQuery) resolved {
	var f resolved
	if len(q.EndpointIDs) == 1 {
		f.EndpointID = q.EndpointIDs[0]
	}
	return f
}

// Logs is one page of the log, newest first (8.2). A range that starts before the raw retention is
// ErrRangeOutsideRetention.
func (s *Scope) Logs(ctx context.Context, q LogQuery) (LogPage, error) {
	if err := q.validate(true); err != nil {
		return LogPage{}, err
	}
	if q.Limit != 25 && q.Limit != 50 && q.Limit != 100 {
		return LogPage{}, ErrBadRequest
	}
	var cur *Cursor
	if q.Cursor != "" {
		c, err := ParseCursor(q.Cursor)
		if err != nil {
			return LogPage{}, err
		}
		cur = &c
	}
	if q.From.Before(s.acc.retentionStart(TableRaw)) {
		return LogPage{}, ErrRangeOutsideRetention
	}
	c, err := s.begin(ctx, maxStatements)
	if err != nil {
		return LogPage{}, err
	}
	defer c.end()
	clients, err := s.logClients(c, q)
	if err != nil {
		return LogPage{}, err
	}
	var rows []LogRow
	err = c.query(s.builder().logs(q, clients, cur, q.Limit+1), func(r driver.Rows) error {
		x, err := scanLogRow(r)
		rows = append(rows, x)
		return err
	})
	if err != nil {
		return LogPage{}, err
	}
	out := LogPage{}
	if len(rows) > q.Limit {
		rows = rows[:q.Limit]
		last := rows[len(rows)-1]
		out.Next = Cursor{TS: uint32(last.TS.Unix()), RowID: last.RowID}.Encode()
	}
	if err := s.attachNames(c, rows, newNameCache()); err != nil {
		return LogPage{}, err
	}
	out.Rows = rows
	if out.Coverage, err = s.coverage(c, TableRaw, q.From, q.To, coverageScope(q), false); err != nil {
		return LogPage{}, err
	}
	return out, nil
}

// maxTail is the most rows a Real-Time poll returns (8.3); the stream sends at most 200 and the rest at the next poll.
const maxTail = 200

// Tail is one Real-Time poll (8.3): the rows after pos, oldest first, from the last 15 minutes. It returns the position of
// the last row it returned, or pos when there is none. A poll that finds no turn or no budget returns the error and the stream
// skips its tick.
func (s *Scope) Tail(ctx context.Context, q LogQuery, pos StreamPos, limit int) ([]LogRow, StreamPos, error) {
	if err := q.validate(false); err != nil {
		return nil, pos, err
	}
	if limit < 1 || limit > maxTail {
		return nil, pos, ErrBadRequest
	}
	c, err := s.begin(ctx, maxStatements)
	if err != nil {
		return nil, pos, err
	}
	defer c.end()
	clients, err := s.logClients(c, q)
	if err != nil {
		return nil, pos, err
	}
	since := s.r.now().Add(-RealTimeWindow)
	var rows []LogRow
	err = c.query(s.builder().tail(q, clients, pos, since, limit), func(r driver.Rows) error {
		x, err := scanLogRow(r)
		rows = append(rows, x)
		return err
	})
	if err != nil {
		return nil, pos, err
	}
	if err := s.attachNames(c, rows, newNameCache()); err != nil {
		return nil, pos, err
	}
	if n := len(rows); n > 0 {
		pos = StreamPos{IngestSeq: rows[n-1].IngestSeq, RowID: rows[n-1].RowID}
	}
	return rows, pos, nil
}

// TailHead is where a stream with no Last-Event-ID starts (8.3): the position of the newest row of the last 15 minutes, or the zero
// position when there is none. It is one statement under one analytics turn, like a poll.
func (s *Scope) TailHead(ctx context.Context) (StreamPos, error) {
	c, err := s.begin(ctx, 1)
	if err != nil {
		return StreamPos{}, err
	}
	defer c.end()
	var pos StreamPos
	err = c.query(s.builder().tailHead(s.r.now().Add(-RealTimeWindow)), func(r driver.Rows) error {
		return r.Scan(&pos.IngestSeq, &pos.RowID)
	})
	return pos, err
}

// The bounds of an export (8.4): rows, and the rows of each block, which is what an export holds in memory.
const (
	MaxExportRows = 50000
	exportBlock   = 2000
	// exportStatements is the statements an export may run: a block each.
	exportStatements = MaxExportRows/exportBlock + 2
)

// ErrStop is what an emit function of Export returns to say it has enough (the bytes of the file reached their bound). The
// export ends and reports it as cut.
var ErrStop = errors.New("analytics: stop")

// Export gives the rows of the query, newest first, to emit, in blocks of 2,000 read one after the other. It stops at 50,000
// rows or when emit returns ErrStop, and says so with truncated. The page and cursor of the query are not read.
func (s *Scope) Export(ctx context.Context, q LogQuery, emit func(LogRow) error) (truncated bool, err error) {
	if err := q.validate(true); err != nil {
		return false, err
	}
	if q.From.Before(s.acc.retentionStart(TableRaw)) {
		return false, ErrRangeOutsideRetention
	}
	c, err := s.beginUnmetered(ctx, exportStatements)
	if err != nil {
		return false, err
	}
	defer c.end()
	clients, err := s.logClients(c, q)
	if err != nil {
		return false, err
	}
	cache := newNameCache()
	var cur *Cursor
	done := 0
	for {
		room := MaxExportRows - done
		// One row past the bound is asked for in the last block only, to know whether the export was cut.
		want := min(exportBlock, room+1)
		var rows []LogRow
		err := c.query(s.builder().logs(q, clients, cur, want), func(r driver.Rows) error {
			x, err := scanLogRow(r)
			rows = append(rows, x)
			return err
		})
		if err != nil {
			return false, err
		}
		more := want == room+1 && len(rows) == want
		full := len(rows) == want
		rows = rows[:min(len(rows), room)]
		if err := s.attachNames(c, rows, cache); err != nil {
			return false, err
		}
		for _, x := range rows {
			if err := emit(x); err != nil {
				if errors.Is(err, ErrStop) {
					return true, nil
				}
				return false, err
			}
		}
		done += len(rows)
		if more {
			return true, nil
		}
		if !full || len(rows) == 0 {
			return false, nil
		}
		last := rows[len(rows)-1]
		cur = &Cursor{TS: uint32(last.TS.Unix()), RowID: last.RowID}
	}
}

// nameCache keeps what a request has already resolved, so a block of an export asks Postgres for the ids it has not seen.
type nameCache struct {
	endpoints map[uuid.UUID]string
	profiles  map[uuid.UUID]string
	clients   map[ClientKey]ClientRef
	asked     map[string]bool
}

func newNameCache() *nameCache {
	return &nameCache{endpoints: map[uuid.UUID]string{}, profiles: map[uuid.UUID]string{}, clients: map[ClientKey]ClientRef{}, asked: map[string]bool{}}
}

// attachNames fills the names of the rows: the Endpoint, the client, the two profiles and the reason. An id the tenant has no
// row for is flagged deleted.
func (s *Scope) attachNames(c *call, rows []LogRow, cache *nameCache) error {
	var nq NameQuery
	askE := func(id uuid.UUID) {
		if id != uuid.Nil && !cache.asked["e"+id.String()] {
			cache.asked["e"+id.String()] = true
			nq.Endpoints = append(nq.Endpoints, id)
		}
	}
	askP := func(id uuid.UUID) {
		if id != uuid.Nil && !cache.asked["p"+id.String()] {
			cache.asked["p"+id.String()] = true
			nq.Profiles = append(nq.Profiles, id)
		}
	}
	for _, x := range rows {
		askE(x.EndpointID)
		askP(x.ProfileID)
		askP(x.Profile2ID)
		if x.ClientID != uuid.Nil && x.EndpointID != uuid.Nil {
			k := ClientKey{EndpointID: x.EndpointID, Hash: x.ClientID}
			if !cache.asked["c"+k.EndpointID.String()+k.Hash.String()] {
				cache.asked["c"+k.EndpointID.String()+k.Hash.String()] = true
				nq.Clients = append(nq.Clients, k)
			}
		}
	}
	// One statement holds at most 1,000 keys of a kind (6.2), and an id that was asked is never asked again, so the ids past the
	// first thousand of a block are sent in more statements and not dropped (they would come out as deleted).
	for _, chunk := range splitNames(nq) {
		got, err := s.names(c, chunk)
		if err != nil {
			return err
		}
		for id, n := range got.Endpoints {
			cache.endpoints[id] = n
		}
		for id, n := range got.Profiles {
			cache.profiles[id] = n
		}
		for k, ref := range got.Clients {
			cache.clients[k] = ref
		}
	}
	for i := range rows {
		x := &rows[i]
		if x.EndpointID != uuid.Nil {
			n, ok := cache.endpoints[x.EndpointID]
			x.EndpointName, x.EndpointDeleted = n, !ok
		}
		if x.ProfileID != uuid.Nil {
			n, ok := cache.profiles[x.ProfileID]
			x.ProfileName, x.ProfileDeleted = n, !ok
		}
		if x.Profile2ID != uuid.Nil {
			n, ok := cache.profiles[x.Profile2ID]
			x.Profile2Name, x.Profile2Deleted = n, !ok
		}
		switch {
		case x.ClientID == uuid.Nil:
			x.ClientLabel = defaultLabel // a query with no label belongs to the client `default` (4.2)
		default:
			ref, ok := cache.clients[ClientKey{EndpointID: x.EndpointID, Hash: x.ClientID}]
			x.ClientLabel, x.ClientDeleted = ref.Label, !ok
			if ref.Alias != "" {
				x.ClientLabel = ref.Alias
			}
		}
		if s.r.cat != nil {
			switch x.RefKind {
			case "filter":
				x.ReasonName = refName(x.DecisionRef, "filter:", func(n uint64) (string, bool) { return s.r.cat.FilterName(uint16(n)) })
			case "service":
				x.ReasonName = refName(x.DecisionRef, "service:", func(n uint64) (string, bool) { return s.r.cat.ServiceName(uint32(n)) })
			}
		}
	}
	return nil
}

// refName names the filter or service of a decision reference such as "filter:12".
func refName(ref, prefix string, name func(uint64) (string, bool)) string {
	n, err := strconv.ParseUint(strings.TrimPrefix(ref, prefix), 10, 32)
	if err != nil {
		return ""
	}
	label, _ := name(n)
	return label
}

// splitNames cuts a name query into parts of at most maxNames keys of each kind.
func splitNames(q NameQuery) []NameQuery {
	n := max(chunks(len(q.Endpoints)), chunks(len(q.Profiles)), chunks(len(q.Rules)), chunks(len(q.Clients)))
	out := make([]NameQuery, n)
	for i := range out {
		out[i] = NameQuery{
			Endpoints: part(q.Endpoints, i),
			Profiles:  part(q.Profiles, i),
			Rules:     part(q.Rules, i),
			Clients:   part(q.Clients, i),
		}
	}
	return out
}

func chunks(n int) int { return (n + maxNames - 1) / maxNames }

func part[T any](s []T, i int) []T {
	lo := i * maxNames
	if lo >= len(s) {
		return nil
	}
	return s[lo:min(len(s), lo+maxNames)]
}
