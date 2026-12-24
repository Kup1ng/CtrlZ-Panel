package api

import (
	"context"
	"sort"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The statistics routes of P5 8.2 and the status of the pipeline behind them. Every handler takes the tenant from the principal of the
// session or token and nothing else, hands it to the reader, and turns the reader's answer into the document's schema. No handler
// builds a query, names a table or reads a row id of another tenant: the client filter is an id that the reader resolves under
// row level security, and an id that is not the tenant's is the answer of an unknown id (404).

// statusCuts is the most cut marks GET /analytics/status lists, the maxItems of its document.
const statusCuts = 70

// statQuery is what the three statistics routes share. The three generated parameter structs differ only in the enum types of two
// members, so each is copied into this one before anything is judged.
type statQuery struct {
	from, to                  int64
	tz                        *string
	profile, endpoint, client *uuid.UUID
	protocol, action          *string
	category, filter, service *int
	rule, domain              *string
	srcCountry, dstCountry    *string
	srcASN, dstASN            *int
}

// rangeAndFilters turns the request into the reader's range and filters. A zone that is not a name of GET /catalog/timezones is a
// bad request; so is a range the reader's grammar refuses, which it says itself.
func (q statQuery) rangeAndFilters() (analytics.Range, analytics.Filters, error) {
	var rng analytics.Range
	rng.From, rng.To = time.Unix(q.from, 0).UTC(), time.Unix(q.to, 0).UTC()
	if q.tz != nil {
		loc, err := zoneOf(*q.tz)
		if err != nil {
			return rng, analytics.Filters{}, err
		}
		rng.TZ = loc
	}
	var f analytics.Filters
	setUUID := func(dst *uuid.UUID, v *uuid.UUID) {
		if v != nil {
			*dst = *v
		}
	}
	setUUID(&f.ProfileID, q.profile)
	setUUID(&f.EndpointID, q.endpoint)
	setUUID(&f.ClientID, q.client)
	if q.protocol != nil {
		f.Protocol = *q.protocol
	}
	if q.action != nil {
		f.Action = *q.action
	}
	if q.category != nil {
		c := uint16(*q.category)
		f.Category = &c
	}
	if q.filter != nil {
		c := uint16(*q.filter)
		f.Filter = &c
	}
	if q.service != nil {
		c := uint32(*q.service)
		f.Service = &c
	}
	if q.rule != nil {
		f.Rule = *q.rule
	}
	if q.domain != nil {
		f.Domain = *q.domain
	}
	if q.srcCountry != nil {
		f.SourceCountry = *q.srcCountry
	}
	if q.dstCountry != nil {
		f.DestinationCountry = *q.dstCountry
	}
	if q.srcASN != nil {
		f.SourceASN = uint32(*q.srcASN)
	}
	if q.dstASN != nil {
		f.DestinationASN = uint32(*q.dstASN)
	}
	return rng, f, nil
}

// zoneOf loads a zone of the catalog. The embedded zone database is the one the compiler resolves too, so a day of a long range is
// the day the tenant's schedules mean.
func zoneOf(name string) (*time.Location, error) {
	if !endpoints.ValidZone(name) {
		return nil, httpx.BadRequest()
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, httpx.BadRequest()
	}
	return loc, nil
}

func enumPtr[T ~string](v *T) *string {
	if v == nil {
		return nil
	}
	s := string(*v)
	return &s
}

// scopeFor is the start of every statistics request: the principal's tenant, its Access, and the scope.
func (s *Server) scopeFor(ctx context.Context) (AnalyticsScope, uuid.UUID, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, uuid.Nil, err
	}
	acc, err := s.an.LoadAccess(ctx, p.TenantID)
	if err != nil {
		return nil, uuid.Nil, analyticsError(err)
	}
	return s.an.Open(ctx, p.TenantID, acc), p.TenantID, nil
}

// GetAnalyticsStatus is GET /analytics/status. It reads Postgres only, so it answers while ClickHouse is down: it is how a page
// tells maintenance from an empty account.
func (s *Server) GetAnalyticsStatus(ctx context.Context, _ gen.GetAnalyticsStatusRequestObject) (gen.GetAnalyticsStatusResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	acc, err := s.an.LoadAccess(ctx, p.TenantID)
	if err != nil {
		return nil, analyticsError(err)
	}
	var out gen.AnalyticsStatus
	switch {
	case acc.IngestSilent:
		// No state row, or one the hub has not refreshed for 90 s: nobody measured the ingest, so it is not ok. It is delayed and not
		// unavailable on purpose: this field also drives the tenant's Statistics and Activity Log pages, which read ClickHouse directly and
		// must keep showing stored history while the writer is quiet. The admin Overview judges the same rows as "Not reporting".
		out.State = gen.AnalyticsStatusState("delayed")
	case acc.IngestState == "delayed":
		out.State = gen.AnalyticsStatusState("delayed")
	case acc.IngestState == "stopped":
		// 8.9: the ingest is stopped, which the page shows as unavailable.
		out.State = gen.AnalyticsStatusState("unavailable")
	default:
		out.State = gen.AnalyticsStatusState("ok")
	}
	if !acc.NewestTS.IsZero() {
		v := acc.NewestTS.Unix()
		out.NewestTs = &v
	}
	out.Retention.RawDays, out.Retention.AggregateMonths = acc.RawDays, acc.AggMonths
	unix := func(t time.Time) *int64 {
		if t.IsZero() {
			return nil
		}
		v := t.Unix()
		return &v
	}
	out.Floors.Raw, out.Floors.All = unix(acc.Tenant.Raw), unix(acc.Tenant.All)
	ids := make([]uuid.UUID, 0, len(acc.Endpoints))
	for id := range acc.Endpoints {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	out.Floors.Endpoints = make([]struct {
		All        *int64    `json:"all,omitempty"`
		EndpointId uuid.UUID `json:"endpoint_id"`
		Raw        *int64    `json:"raw,omitempty"`
	}, 0, len(ids))
	for _, id := range ids {
		f := acc.Endpoints[id]
		if f.Raw.IsZero() && f.All.IsZero() {
			continue
		}
		out.Floors.Endpoints = append(out.Floors.Endpoints, struct {
			All        *int64    `json:"all,omitempty"`
			EndpointId uuid.UUID `json:"endpoint_id"`
			Raw        *int64    `json:"raw,omitempty"`
		}{All: unix(f.All), EndpointId: id, Raw: unix(f.Raw)})
	}
	for _, level := range acc.Levels {
		switch level {
		case "none":
			out.Levels.None++
		case "some":
			out.Levels.Some++
		case "full":
			out.Levels.Full++
		}
	}
	out.Realtime.Used, out.Realtime.Max = s.an.Streams(p.TenantID.String()), acc.MaxRealtime
	// The route lists the newest 70, at least 35 days, which is past the longest raw log the Activity Log shows; the reader holds more, for
	// the rollups (5.6).
	cuts := acc.LogCuts[:min(len(acc.LogCuts), statusCuts)]
	out.LogRows = &struct {
		Cuts []struct {
			Day    int64                                `json:"day"`
			Reason gen.AnalyticsStatusLogRowsCutsReason `json:"reason"`
		} `json:"cuts"`
		Max int `json:"max"`
	}{Max: acc.LogRowsPerDay, Cuts: make([]struct {
		Day    int64                                `json:"day"`
		Reason gen.AnalyticsStatusLogRowsCutsReason `json:"reason"`
	}, len(cuts))}
	for i, c := range cuts {
		out.LogRows.Cuts[i].Day, out.LogRows.Cuts[i].Reason = c.Day.Unix(), gen.AnalyticsStatusLogRowsCutsReason(c.Reason)
	}
	// The banner the admin switched on (p7-admin-ops 8.3). It announces and stops nothing: the state above is what the ingest says, and this is only text.
	err = s.readTenant(ctx, p.TenantID, func(tx store.Tx) error {
		text, until, found, err := tx.MaintenanceNotice(p.UserID, s.now())
		if err != nil || !found {
			return err
		}
		out.Maintenance = &struct {
			Text  string     `json:"text"`
			Until *time.Time `json:"until,omitempty"`
		}{Text: text, Until: until}
		return nil
	})
	if err != nil {
		// Only text is lost. The pipeline state above is what the Statistics, Activity Log and Domain Test pages poll, so a failed read of the
		// banner must not take it down: the answer goes out without the banner and the next poll tries again.
		out.Maintenance = nil
		s.d.Log.Warn("the maintenance banner could not be read", logattr.Enum("error_class", logattr.ErrOther))
	}
	return gen.GetAnalyticsStatus200JSONResponse(out), nil
}

func rangeOut(e analytics.Effective) gen.AnalyticsRange {
	name := "Asia/Tehran"
	if e.TZ != nil {
		name = e.TZ.String()
	}
	return gen.AnalyticsRange{From: e.From.Unix(), To: e.To.Unix(), Step: gen.AnalyticsRangeStep(e.Step.String()), Tz: name, TzSnapped: e.TZSnapped}
}

func coverageOut(c analytics.Coverage) gen.AnalyticsCoverage {
	out := gen.AnalyticsCoverage{From: c.From.Unix(), To: c.To.Unix(), Share: c.Share, Reasons: make([]gen.AnalyticsCoverageReasons, 0, len(c.Reasons))}
	for _, r := range c.Reasons {
		out.Reasons = append(out.Reasons, gen.AnalyticsCoverageReasons(r))
	}
	return out
}

func countsOut(c analytics.Counts) gen.AnalyticsCounts {
	return gen.AnalyticsCounts{Queries: int64(c.Queries), Blocked: int64(c.Blocked), Bypassed: int64(c.Bypassed), Redirected: int64(c.Redirected), Refused: int64(c.Refused)}
}

// GetAnalyticsSummary is GET /analytics/summary.
func (s *Server) GetAnalyticsSummary(ctx context.Context, req gen.GetAnalyticsSummaryRequestObject) (gen.GetAnalyticsSummaryResponseObject, error) {
	p := req.Params
	q := statQuery{from: p.From, to: p.To, tz: p.Tz, profile: p.ProfileId, endpoint: p.EndpointId, client: p.ClientId,
		protocol: enumPtr(p.Protocol), action: enumPtr(p.Action), category: p.Category, filter: p.Filter, service: p.Service,
		rule: p.Rule, domain: p.Domain, srcCountry: p.SourceCountry, dstCountry: p.DestinationCountry, srcASN: p.SourceAsn, dstASN: p.DestinationAsn}
	rng, f, err := q.rangeAndFilters()
	if err != nil {
		return nil, err
	}
	scope, _, err := s.scopeFor(ctx)
	if err != nil {
		return nil, err
	}
	sum, err := scope.Summary(ctx, rng, f)
	if err != nil {
		return nil, analyticsError(err)
	}
	var out gen.AnalyticsSummary
	out.Range, out.Coverage = rangeOut(sum.Range), coverageOut(sum.Coverage)
	out.Current = countsOut(sum.Current)
	if sum.Previous != nil {
		p := countsOut(*sum.Previous)
		out.Previous = &p
	}
	out.Encrypted.Share = sum.Encrypted.Share
	bp := sum.Encrypted.ByProtocol
	out.Encrypted.ByProtocol.Udp, out.Encrypted.ByProtocol.Tcp = int64(bp["udp"]), int64(bp["tcp"])
	out.Encrypted.ByProtocol.Doh, out.Encrypted.ByProtocol.Dot = int64(bp["doh"]), int64(bp["dot"])
	out.Encrypted.ByProtocol.Doq, out.Encrypted.ByProtocol.Doh3 = int64(bp["doq"]), int64(bp["doh3"])
	out.BenignBlocks.Count, out.BenignBlocks.Share = int64(sum.BenignBlocks.Count), sum.BenignBlocks.Share
	out.HomeCountry.Share = sum.HomeCountry.Share
	out.HomeCountry.Coverage = coverageOut(sum.HomeCountry.Coverage)
	out.HomeCountry.Countries = make([]struct {
		Code    string `json:"code"`
		Queries int64  `json:"queries"`
	}, 0, len(sum.HomeCountry.Countries))
	for _, c := range sum.HomeCountry.Countries {
		out.HomeCountry.Countries = append(out.HomeCountry.Countries, struct {
			Code    string `json:"code"`
			Queries int64  `json:"queries"`
		}{Code: c.Code, Queries: int64(c.Queries)})
	}
	return gen.GetAnalyticsSummary200JSONResponse(out), nil
}

// GetAnalyticsSeries is GET /analytics/series.
func (s *Server) GetAnalyticsSeries(ctx context.Context, req gen.GetAnalyticsSeriesRequestObject) (gen.GetAnalyticsSeriesResponseObject, error) {
	p := req.Params
	q := statQuery{from: p.From, to: p.To, tz: p.Tz, profile: p.ProfileId, endpoint: p.EndpointId, client: p.ClientId,
		protocol: enumPtr(p.Protocol), action: enumPtr(p.Action), category: p.Category, filter: p.Filter, service: p.Service,
		rule: p.Rule, domain: p.Domain, srcCountry: p.SourceCountry, dstCountry: p.DestinationCountry, srcASN: p.SourceAsn, dstASN: p.DestinationAsn}
	rng, f, err := q.rangeAndFilters()
	if err != nil {
		return nil, err
	}
	scope, _, err := s.scopeFor(ctx)
	if err != nil {
		return nil, err
	}
	ser, err := scope.Series(ctx, rng, f)
	if err != nil {
		return nil, analyticsError(err)
	}
	out := gen.AnalyticsSeries{Range: rangeOut(ser.Range), Coverage: coverageOut(ser.Coverage)}
	out.Points = make([]struct {
		Block    int64 `json:"block"`
		Bypass   int64 `json:"bypass"`
		Redirect int64 `json:"redirect"`
		T        int64 `json:"t"`
	}, 0, len(ser.Points))
	for _, pt := range ser.Points {
		out.Points = append(out.Points, struct {
			Block    int64 `json:"block"`
			Bypass   int64 `json:"bypass"`
			Redirect int64 `json:"redirect"`
			T        int64 `json:"t"`
		}{Block: int64(pt.Block), Bypass: int64(pt.Bypass), Redirect: int64(pt.Redirect), T: pt.T.Unix()})
	}
	return gen.GetAnalyticsSeries200JSONResponse(out), nil
}

// GetAnalyticsTop is GET /analytics/top.
func (s *Server) GetAnalyticsTop(ctx context.Context, req gen.GetAnalyticsTopRequestObject) (gen.GetAnalyticsTopResponseObject, error) {
	p := req.Params
	q := statQuery{from: p.From, to: p.To, tz: p.Tz, profile: p.ProfileId, endpoint: p.EndpointId, client: p.ClientId,
		protocol: enumPtr(p.Protocol), action: enumPtr(p.Action), category: p.Category, filter: p.Filter, service: p.Service,
		rule: p.Rule, domain: p.Domain, srcCountry: p.SourceCountry, dstCountry: p.DestinationCountry, srcASN: p.SourceAsn, dstASN: p.DestinationAsn}
	rng, f, err := q.rangeAndFilters()
	if err != nil {
		return nil, err
	}
	tr := analytics.TopRequest{By: analytics.By(p.By), Sort: analytics.SortDesc, Limit: 10, Range: rng, Filters: f}
	if p.Sort != nil {
		tr.Sort = analytics.SortOrder(*p.Sort)
	}
	if p.Limit != nil {
		tr.Limit = *p.Limit
	}
	// `trending` is for the lists that compare a period with the one before it (8.2); the reader judges the rest of the grammar.
	if tr.Sort == analytics.SortTrending && tr.By != analytics.ByEndpoint && tr.By != analytics.ByClient {
		return nil, httpx.BadRequest()
	}
	scope, _, err := s.scopeFor(ctx)
	if err != nil {
		return nil, err
	}
	top, err := scope.Top(ctx, tr)
	if err != nil {
		return nil, analyticsError(err)
	}
	out := gen.AnalyticsTop{Range: rangeOut(top.Range), Coverage: coverageOut(top.Coverage), Rest: int64(top.Rest), Total: int64(top.Total)}
	if tr.Sort == analytics.SortTrending {
		out.Comparable = &top.Comparable
	}
	type item = struct {
		Deleted    *bool                       `json:"deleted,omitempty"`
		EndpointId *uuid.UUID                  `json:"endpoint_id,omitempty"`
		Group      *gen.AnalyticsTopItemsGroup `json:"group,omitempty"`
		Key        *string                     `json:"key,omitempty"`
		Label      *string                     `json:"label,omitempty"`
		Other      *bool                       `json:"other,omitempty"`
		Previous   *int64                      `json:"previous,omitempty"`
		Queries    int64                       `json:"queries"`
		Share      float64                     `json:"share"`
	}
	items := make([]item, 0, len(top.Items))
	for _, it := range top.Items {
		o := item{Queries: int64(it.Queries), Share: it.Share}
		if it.Key != "" {
			k := it.Key
			o.Key = &k
		}
		if it.Label != "" {
			l := it.Label
			o.Label = &l
		}
		if it.Deleted {
			t := true
			o.Deleted = &t
		}
		if it.Other {
			t := true
			o.Other = &t
		}
		if it.Endpoint != uuid.Nil {
			e := it.Endpoint
			o.EndpointId = &e
		}
		if it.Previous != nil {
			v := int64(*it.Previous)
			o.Previous = &v
		}
		if it.Group != "" {
			g := gen.AnalyticsTopItemsGroup(it.Group)
			o.Group = &g
		}
		items = append(items, o)
	}
	out.Items = items
	return gen.GetAnalyticsTop200JSONResponse(out), nil
}

// ---- the log -------------------------------------------------------------------------------------------------------------------

// logParams is what the three log routes share (the page, the export and the stream).
type logParams struct {
	endpoint, client, profile *[]uuid.UUID
	action, protocol, rcode   *[]string
	qtype, filter, service    *[]int
	location                  *[]int
	q                         *string
}

func (l logParams) query() analytics.LogQuery {
	var q analytics.LogQuery
	if l.endpoint != nil {
		q.EndpointIDs = *l.endpoint
	}
	if l.client != nil {
		q.ClientIDs = *l.client
	}
	if l.profile != nil {
		q.ProfileIDs = *l.profile
	}
	if l.action != nil {
		q.Actions = *l.action
	}
	if l.protocol != nil {
		q.Protocols = *l.protocol
	}
	if l.rcode != nil {
		q.RCodes = *l.rcode
	}
	u16 := func(in *[]int) []uint16 {
		if in == nil {
			return nil
		}
		out := make([]uint16, len(*in))
		for i, v := range *in {
			out[i] = uint16(v)
		}
		return out
	}
	q.QTypes, q.Filters, q.Locations = u16(l.qtype), u16(l.filter), u16(l.location)
	if l.service != nil {
		q.Services = make([]uint32, len(*l.service))
		for i, v := range *l.service {
			q.Services[i] = uint32(v)
		}
	}
	if l.q != nil {
		q.Q = *l.q
	}
	return q
}

// ListAnalyticsLogs is GET /analytics/logs.
func (s *Server) ListAnalyticsLogs(ctx context.Context, req gen.ListAnalyticsLogsRequestObject) (gen.ListAnalyticsLogsResponseObject, error) {
	p := req.Params
	q := logParams{p.EndpointId, p.ClientId, p.ProfileId, p.Action, p.Protocol, p.Rcode, p.Qtype, p.Filter, p.Service, p.Location, p.Q}.query()
	q.From, q.To = time.Unix(p.From, 0).UTC(), time.Unix(p.To, 0).UTC()
	q.Limit = 25
	if p.Limit != nil {
		q.Limit = int(*p.Limit)
	}
	if p.Cursor != nil {
		q.Cursor = *p.Cursor
	}
	scope, _, err := s.scopeFor(ctx)
	if err != nil {
		return nil, err
	}
	page, err := scope.Logs(ctx, q)
	if err != nil {
		return nil, analyticsError(err)
	}
	out := gen.AnalyticsLogPage{Coverage: coverageOut(page.Coverage), Rows: make([]gen.AnalyticsLogRow, 0, len(page.Rows))}
	for _, r := range page.Rows {
		out.Rows = append(out.Rows, logRowOut(r))
	}
	if page.Next != "" {
		n := page.Next
		out.NextCursor = &n
	}
	return gen.ListAnalyticsLogs200JSONResponse(out), nil
}

// logRowOut is the API form of a row (8.2): the columns of the raw log and the names. An id that is nil is left out, a name
// that is empty is left out, and a deleted flag appears only when it is true.
func logRowOut(r analytics.LogRow) gen.AnalyticsLogRow {
	o := gen.AnalyticsLogRow{
		Ts: r.TS.Unix(), RowId: strconv.FormatUint(r.RowID, 10), EndpointId: r.EndpointID, ClientId: r.ClientID,
		Qname: r.Qname, Qtype: int(r.QType), Rcode: int(r.RCode), Action: r.Action, DecisionStage: r.DecisionStage,
		RefKind: r.RefKind, DecisionRef: r.DecisionRef, Location: int(r.Location), Protocol: r.Protocol,
		SourceCountry: r.SourceCountry, SourceAsn: int64(r.SourceASN), AnswerCountry: r.AnswerCountry, Asn: int64(r.ASN),
		CnameChain: r.CNAMEChain, ConfigSeq: int64(r.ConfigSeq), CatalogVersion: int64(r.CatalogVersion),
		TrafficCat: int(r.TrafficCat), LatencyUs: int64(r.LatencyUS),
	}
	if o.CnameChain == nil {
		o.CnameChain = []string{}
	}
	o.SourceIp = r.SourceIPText
	str := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	flag := func(b bool) *bool {
		if !b {
			return nil
		}
		return &b
	}
	id := func(v uuid.UUID) *uuid.UUID {
		if v == uuid.Nil {
			return nil
		}
		return &v
	}
	o.EndpointName, o.EndpointDeleted = str(r.EndpointName), flag(r.EndpointDeleted)
	o.ClientLabel, o.ClientDeleted = str(r.ClientLabel), flag(r.ClientDeleted)
	o.ProfileId, o.ProfileName, o.ProfileDeleted = id(r.ProfileID), str(r.ProfileName), flag(r.ProfileDeleted)
	o.Profile2Id, o.Profile2Name, o.Profile2Deleted = id(r.Profile2ID), str(r.Profile2Name), flag(r.Profile2Deleted)
	o.ScheduleWindowId = id(r.ScheduleWindowID)
	o.ReasonName = str(r.ReasonName)
	return o
}
