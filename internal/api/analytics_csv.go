package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// The CSV export of the Activity Log (p5-analytics 8.4, T-299). It is a heavy operation of the `place` pool (P2 6.5): the pipeline
// holds the tenant's one place, queues for the work pool with the weight of 16 MiB, and sends the file from the spool after the
// handler has returned. The handler reads blocks of 2,000 rows from the reader and renders them into pages of memory that the
// response then writes out, so the answer is whole before the first byte is sent and a failure in the middle is an ordinary error
// answer and never a half file.

const (
	// maxCSVBytes is the bound of 8.4: a file is cut at 15 MiB, which is under the 16 MiB answer ceiling of the spool.
	maxCSVBytes = 15 << 20
	csvPage     = 256 << 10
	// csvBOM is the byte order mark, so a spreadsheet opens the file as UTF-8 and a Persian name is not read as Latin-1.
	csvBOM = "\xef\xbb\xbf"
)

// csvHeader is the first line of the file. The names are the ones of the API row. It is a function and not a package variable
// so that no code can change the header of every later export (the lint of package level state).
func csvHeader() []string {
	return []string{
		"time", "row_id", "endpoint_id", "endpoint", "client_id", "client", "profile_id", "profile", "profile2_id", "profile2",
		"schedule_window_id", "domain", "qtype", "rcode", "action", "stage", "ref_kind", "ref", "reason", "location", "protocol",
		"source_ip", "source_country", "source_asn", "answer_country", "asn", "cname_chain", "config_seq", "catalog_version",
		"category", "latency_us",
	}
}

// csvText is a text cell: the formula-injection rule of 8.4, then RFC 4180 quoting. A cell that begins with `=`, `+`, `-`, `@`, a tab
// or a carriage return gets a leading apostrophe, so a spreadsheet reads it as text and never as a formula. The names in a log are
// what strangers sent (a domain is whatever a device asked for), so every cell that came from the wire goes through here; a number
// the server made does not, since it cannot begin with those characters.
func csvText(s string) string {
	if s != "" {
		switch s[0] {
		case '=', '+', '-', '@', '\t', '\r':
			s = "'" + s
		}
	}
	return csvQuote(s)
}

func csvQuote(s string) string {
	if !strings.ContainsAny(s, "\",\r\n") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// csvLine renders one row. Times are RFC 3339 with the offset of the zone the request named.
func csvLine(r analytics.LogRow, loc *time.Location) string {
	idText := func(v uuid.UUID) string {
		if v == uuid.Nil {
			return ""
		}
		return v.String()
	}
	cells := []string{
		r.TS.In(loc).Format(time.RFC3339),
		strconv.FormatUint(r.RowID, 10),
		idText(r.EndpointID), csvText(r.EndpointName),
		idText(r.ClientID), csvText(r.ClientLabel),
		idText(r.ProfileID), csvText(r.ProfileName),
		idText(r.Profile2ID), csvText(r.Profile2Name),
		idText(r.ScheduleWindowID),
		csvText(r.Qname),
		strconv.Itoa(int(r.QType)), strconv.Itoa(int(r.RCode)),
		csvText(r.Action), csvText(r.DecisionStage), csvText(r.RefKind), csvText(r.DecisionRef), csvText(r.ReasonName),
		strconv.Itoa(int(r.Location)), csvText(r.Protocol),
		csvText(r.SourceIPText), csvText(r.SourceCountry), strconv.FormatUint(uint64(r.SourceASN), 10),
		csvText(r.AnswerCountry), strconv.FormatUint(uint64(r.ASN), 10),
		csvText(strings.Join(r.CNAMEChain, " ")),
		strconv.FormatUint(r.ConfigSeq, 10), strconv.FormatUint(r.CatalogVersion, 10),
		strconv.Itoa(int(r.TrafficCat)), strconv.FormatUint(uint64(r.LatencyUS), 10),
	}
	return strings.Join(cells, ",") + "\r\n"
}

// csvPages is the file in pages of memory. A flat buffer that doubles would hold up to twice the 15 MiB the weight of the operation
// counts; pages hold what was written and the slack of one.
type csvPages struct {
	pages [][]byte
	size  int
}

func (c *csvPages) write(s string) {
	for len(s) > 0 {
		if n := len(c.pages); n == 0 || len(c.pages[n-1]) == cap(c.pages[n-1]) {
			c.pages = append(c.pages, make([]byte, 0, csvPage))
		}
		last := &c.pages[len(c.pages)-1]
		k := min(len(s), cap(*last)-len(*last))
		*last = append(*last, s[:k]...)
		s = s[k:]
		c.size += k
	}
}

// logCSVResponse is the answer: the pages, whether the file was cut, and the header that says so.
type logCSVResponse struct {
	pages     *csvPages
	truncated bool
}

// VisitExportAnalyticsLogsResponse implements gen.ExportAnalyticsLogsResponseObject.
func (r logCSVResponse) VisitExportAnalyticsLogsResponse(w http.ResponseWriter) error {
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="activity-log.csv"`)
	h.Set("Cache-Control", "no-store")
	if r.truncated {
		h.Set("X-Ctrlz-Truncated", "1")
	}
	w.WriteHeader(http.StatusOK)
	for _, p := range r.pages.pages {
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

var _ gen.ExportAnalyticsLogsResponseObject = logCSVResponse{}

// ExportAnalyticsLogs is GET /analytics/logs/export.
func (s *Server) ExportAnalyticsLogs(ctx context.Context, req gen.ExportAnalyticsLogsRequestObject) (gen.ExportAnalyticsLogsResponseObject, error) {
	p := req.Params
	q := logParams{p.EndpointId, p.ClientId, p.ProfileId, p.Action, p.Protocol, p.Rcode, p.Qtype, p.Filter, p.Service, p.Location, p.Q}.query()
	q.From, q.To = time.Unix(p.From, 0).UTC(), time.Unix(p.To, 0).UTC()
	loc, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		return nil, httpx.Internal()
	}
	if p.Tz != nil {
		if loc, err = zoneOf(*p.Tz); err != nil {
			return nil, err
		}
	}
	scope, _, err := s.scopeFor(ctx)
	if err != nil {
		return nil, err
	}
	pages := &csvPages{}
	pages.write(csvBOM + strings.Join(csvHeader(), ",") + "\r\n")
	truncated, err := scope.Export(ctx, q, func(row analytics.LogRow) error {
		line := csvLine(row, loc)
		if pages.size+len(line) > maxCSVBytes {
			return analytics.ErrStop
		}
		pages.write(line)
		return nil
	})
	if err != nil {
		return nil, analyticsError(err)
	}
	return logCSVResponse{pages: pages, truncated: truncated}, nil
}
