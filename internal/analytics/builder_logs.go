package analytics

import (
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// maxFilterValues is how many values one log filter takes (8.2).
const maxFilterValues = 20

// LogQuery is a request for log rows (8.2): the range, the filters of the Activity Log, a search, a page. Each list takes at
// most 20 values; an empty list is no filter.
type LogQuery struct {
	From, To time.Time
	// ClientIDs are the ids of clients rows. The reader sends the ClientHash of each label.
	EndpointIDs, ClientIDs, ProfileIDs []uuid.UUID
	Actions, Protocols                 []string
	// RCodes are NOERROR, NXDOMAIN, SERVFAIL, REFUSED and other.
	RCodes    []string
	QTypes    []uint16
	Filters   []uint16
	Services  []uint32
	Locations []uint16
	// Q is 1 to maxNameText characters in the form of qname_norm: a substring, a suffix when it starts with a dot, the exact name in
	// quotes.
	Q string
	// Limit is 25, 50 or 100 and Cursor the one a previous page returned. Neither is read by Export or Tail.
	Limit  int
	Cursor string
}

// rcodeCond is the condition of a name of 8.2: the four RCODEs and "other", which is every other value.
func rcodeCond(name string) (string, bool) {
	switch name {
	case "NOERROR":
		return "rcode = 0", true
	case "NXDOMAIN":
		return "rcode = 3", true
	case "SERVFAIL":
		return "rcode = 2", true
	case "REFUSED":
		return "rcode = 5", true
	case "other":
		return "rcode NOT IN (0, 2, 3, 5)", true
	}
	return "", false
}

// hasSearch says whether the query searches at all. A text of blanks is no search, like the empty one (the schema of `q` accepts
// both, and a value the document lets through must be answered and not refused: the boundary fuzz sends "   " to every string).
func (q LogQuery) hasSearch() bool { return strings.TrimSpace(q.Q) != "" }

// validate judges the grammar of the query; the resolved client hashes are the caller's.
func (q LogQuery) validate(rangeRequired bool) error {
	if rangeRequired && (q.From.IsZero() || q.To.IsZero() || !q.To.After(q.From) || q.To.Sub(q.From) > maxRange) {
		return ErrBadRequest
	}
	for _, n := range []int{len(q.EndpointIDs), len(q.ClientIDs), len(q.ProfileIDs), len(q.Actions), len(q.Protocols), len(q.RCodes),
		len(q.QTypes), len(q.Filters), len(q.Services), len(q.Locations)} {
		if n > maxFilterValues {
			return ErrBadRequest
		}
	}
	for _, a := range q.Actions {
		if !isAction(a) {
			return ErrBadRequest
		}
	}
	for _, p := range q.Protocols {
		if !isProtocol(p) {
			return ErrBadRequest
		}
	}
	for _, r := range q.RCodes {
		if _, ok := rcodeCond(r); !ok {
			return ErrBadRequest
		}
	}
	if q.hasSearch() {
		if _, _, err := searchOf(q.Q); err != nil {
			return err
		}
	}
	return nil
}

// searchKind is how the search text matches qname_norm.
type searchKind int

const (
	searchSubstring searchKind = iota + 1
	searchSuffix
	searchExact
)

// searchOf reads the three forms of 8.2: "name" exact, .suffix, and anything else a substring. The text is lower-cased and
// must be in the form of qname_norm, which is also what keeps a control or bidi character out of a statement.
func searchOf(raw string) (searchKind, string, error) {
	if l := len(raw); l < 1 || l > maxNameText {
		return 0, "", ErrBadRequest
	}
	kind, text := searchSubstring, normQ(raw)
	switch {
	case len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"':
		kind, text = searchExact, text[1:len(text)-1]
	case text[0] == '.':
		kind = searchSuffix
	}
	if !reName.MatchString(text) {
		return 0, "", ErrBadRequest
	}
	return kind, text, nil
}

// Cursor is the position of a row of the log: the order is (ts, row_id) descending.
type Cursor struct {
	TS    uint32
	RowID uint64
}

// Encode is the base64url text a page carries.
func (c Cursor) Encode() string {
	var b [12]byte
	binary.BigEndian.PutUint32(b[:4], c.TS)
	binary.BigEndian.PutUint64(b[4:], c.RowID)
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// ParseCursor reads a cursor; anything else is ErrBadCursor.
func ParseCursor(s string) (Cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 12 {
		return Cursor{}, ErrBadCursor
	}
	return Cursor{TS: binary.BigEndian.Uint32(b[:4]), RowID: binary.BigEndian.Uint64(b[4:])}, nil
}

// logColumns is the select list of a log row, in the order scanRow reads them: every column of dns_raw but tenant_id, node_id
// and the two TTL columns, with the enums as text and the time as a UInt32.
const logColumns = "toUInt32(ts), row_id, endpoint_id, client_id, profile_id, profile2_id, schedule_window_id, qname_norm, qtype, rcode, " +
	"toString(action), toString(decision_stage), toString(ref_kind), decision_ref, location, toString(protocol), source_ip, " +
	"source_country, source_asn, answer_country, asn, cname_chain, config_seq, catalog_version, traffic_cat, latency_us, ingest_seq"

// logWhere writes the filters of a log query. clients are the clients of ClientIDs as the tables hold them.
func (q *qb) logWhere(f LogQuery, clients []clientSel) {
	if len(f.EndpointIDs) > 0 {
		q.w(" AND endpoint_id IN " + q.p("Array(UUID)", strs(f.EndpointIDs)))
	}
	if len(clients) > 0 {
		// One group for each client: its Endpoint and its hashes, so that a label two Endpoints share selects only one of them.
		q.w(" AND (")
		for i, c := range clients {
			if i > 0 {
				q.w(" OR ")
			}
			q.w("(endpoint_id = " + q.p("UUID", c.Endpoint.String()) + " AND client_id IN " + q.p("Array(UUID)", strs(c.Hashes)) + ")")
		}
		q.w(")")
	}
	if len(f.ProfileIDs) > 0 {
		p := q.p("Array(UUID)", strs(f.ProfileIDs))
		q.w(" AND (profile_id IN " + p + " OR profile2_id IN " + p + ")")
	}
	if len(f.Actions) > 0 {
		q.w(" AND action IN (" + enumList(isAction, f.Actions) + ")")
	}
	if len(f.Protocols) > 0 {
		q.w(" AND protocol IN (" + enumList(isProtocol, f.Protocols) + ")")
	}
	if len(f.RCodes) > 0 {
		var cs []string
		for _, r := range f.RCodes {
			cond, _ := rcodeCond(r)
			cs = append(cs, cond)
		}
		q.w(" AND (" + strings.Join(cs, " OR ") + ")")
	}
	if len(f.QTypes) > 0 {
		q.w(" AND qtype IN " + q.p("Array(UInt16)", f.QTypes))
	}
	if len(f.Filters) > 0 {
		refs := make([]string, len(f.Filters))
		for i, id := range f.Filters {
			refs[i] = "filter:" + strconv.FormatUint(uint64(id), 10)
		}
		q.w(" AND ref_kind = 'filter' AND decision_ref IN " + q.p("Array(String)", refs))
	}
	if len(f.Services) > 0 {
		refs := make([]string, len(f.Services))
		for i, id := range f.Services {
			refs[i] = "service:" + strconv.FormatUint(uint64(id), 10)
		}
		q.w(" AND ref_kind = 'service' AND decision_ref IN " + q.p("Array(String)", refs))
	}
	if len(f.Locations) > 0 {
		q.w(" AND location IN " + q.p("Array(UInt16)", f.Locations))
	}
	if f.hasSearch() {
		kind, text, _ := searchOf(f.Q) // judged by validate
		switch kind {
		case searchExact:
			q.w(" AND qname_norm = " + q.p("String", text))
		case searchSuffix:
			q.w(" AND endsWith(qname_norm, " + q.p("String", text) + ")")
		default:
			// LIKE and not position(): i_qname (ngrambf_v1) is asked only by the functions it knows, and position is not one
			// of them, so a search with it read every granule of the account in the range.
			q.w(" AND qname_norm LIKE " + q.p("String", containsPattern(text)))
		}
	}
}

// containsPattern is the LIKE pattern of a substring search. The characters LIKE reads as more than themselves are escaped so
// that they match as written: a search has `_` in ordinary names (_dmarc) and `\` in the names the log shows escaped.
func containsPattern(text string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`).Replace(text) + "%"
}

// enumList writes the values of a fixed set as literals, skipping any that is not in it (validate refused those).
func enumList(ok func(string) bool, vals []string) string {
	var out []string
	for _, v := range vals {
		if ok(v) {
			out = append(out, "'"+v+"'")
		}
	}
	if len(out) == 0 {
		return "''"
	}
	return strings.Join(out, ", ")
}

// logs is one page of the log, newest first. It asks for one row more than the page, which says whether there is a next one.
func (b builder) logs(f LogQuery, clients []clientSel, cur *Cursor, limit int) stmt {
	q := newQB(b.tenant, b.acc)
	q.w("SELECT " + logColumns + " ")
	q.from(TableRaw)
	q.rng(TableRaw, f.From, f.To)
	if cur != nil {
		ts := q.p("UInt32", cur.TS)
		q.w(" AND (ts < toDateTime(" + ts + ", 'UTC') OR (ts = toDateTime(" + ts + ", 'UTC') AND row_id < " + q.p("UInt64", cur.RowID) + "))")
	}
	q.logWhere(f, clients)
	q.w(" ORDER BY ts DESC, row_id DESC LIMIT " + q.p("UInt32", uint32(limit)))
	return q.stmt()
}

// RealTimeWindow is how far back a Real-Time poll reads (8.3): late rows of either node still appear, and the read is bounded.
const RealTimeWindow = 15 * time.Minute

// StreamPos is where a Real-Time stream is: the last (ingest_seq, row_id) it sent.
type StreamPos struct {
	IngestSeq uint64
	RowID     uint64
}

// tail reads the rows that came after pos, oldest first. A block becomes visible whole and in the order of ingest_seq (5.4),
// so no row is skipped between two polls.
func (b builder) tail(f LogQuery, clients []clientSel, pos StreamPos, since time.Time, limit int) stmt {
	q := newQB(b.tenant, b.acc)
	q.w("SELECT " + logColumns + " ")
	q.from(TableRaw)
	q.w(" AND ts >= toDateTime(" + q.p("UInt32", u32(since)) + ", 'UTC')")
	seq := q.p("UInt64", pos.IngestSeq)
	q.w(" AND (ingest_seq > " + seq + " OR (ingest_seq = " + seq + " AND row_id > " + q.p("UInt64", pos.RowID) + "))")
	q.logWhere(f, clients)
	q.w(" ORDER BY ingest_seq ASC, row_id ASC LIMIT " + q.p("UInt32", uint32(limit)))
	return q.stmt()
}

// tailHead is the position of the newest row of the last 15 minutes in the order a stream reads (ingest_seq, row_id), whatever
// the filters: a stream that opens with no Last-Event-ID starts after it, so it carries rows that arrive and not the history that
// the page already shows from the log (8.3). The same floors as every read apply, so a cleared row is not the head.
func (b builder) tailHead(since time.Time) stmt {
	q := newQB(b.tenant, b.acc)
	q.w("SELECT ingest_seq, row_id ")
	q.from(TableRaw)
	q.w(" AND ts >= toDateTime(" + q.p("UInt32", u32(since)) + ", 'UTC')")
	q.w(" ORDER BY ingest_seq DESC, row_id DESC LIMIT 1")
	return q.stmt()
}

// previewNames is the stream of the filter preview (9.2): the names the profile's devices asked, grouped, most asked first.
// The profile may stand in either slot of a row.
func (b builder) previewNames(profile uuid.UUID, from, to time.Time, limit int, withSourceCountry bool) stmt {
	q := newQB(b.tenant, b.acc)
	sc := ""
	if withSourceCountry {
		sc = ", source_country"
	}
	q.w("SELECT qname_norm, profile_id, profile2_id, qtype, any(answer_country), arraySlice(any(cname_chain), 1, 8)" + sc + ", count() AS n ")
	q.from(TableRaw)
	q.rng(TableRaw, from, to)
	p := q.p("UUID", profile.String())
	q.w(" AND (profile_id = " + p + " OR profile2_id = " + p + ")")
	q.w(" GROUP BY qname_norm, profile_id, profile2_id, qtype" + sc + " ORDER BY n DESC, qname_norm ASC LIMIT " + q.p("UInt32", uint32(limit)))
	return q.stmt()
}

// previewSeries is the 30 minute series of the names a preview kept, from the raw log.
func (b builder) previewSeries(profile uuid.UUID, names []string, from, to time.Time) stmt {
	q := newQB(b.tenant, b.acc)
	q.w("SELECT toUInt32(toStartOfInterval(ts, INTERVAL 30 MINUTE)) AS t, count() ")
	q.from(TableRaw)
	q.rng(TableRaw, from, to)
	p := q.p("UUID", profile.String())
	q.w(" AND (profile_id = " + p + " OR profile2_id = " + p + ") AND qname_norm IN " + q.p("Array(String)", names))
	q.w(" GROUP BY t ORDER BY t")
	return q.stmt()
}
