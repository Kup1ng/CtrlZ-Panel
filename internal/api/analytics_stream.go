package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Real-Time (p5-analytics 8.3, T-297): the Activity Log as server-sent events.
//
// The stream polls ClickHouse every 2 seconds through a scope opened again, with the floors read again, for each poll, so it has one data path and one isolation.
// It holds one of the tenant's Real-Time places for as long as it lives and no ordinary turn and no connection between two polls;
// each poll takes an analytics turn and skips its tick when there is none. A stream lasts at most 30 minutes, and every 30 seconds
// its session is judged again without sliding the idle limit (an unattended page must not keep a session alive, FE 8.5).

// streamTimings are the clocks of a stream. They are fields of the server so that a test can run a stream in milliseconds.
type streamTimings struct {
	poll, tick, judge, life, write time.Duration
}

func defaultStreamTimings() streamTimings {
	return streamTimings{poll: 2 * time.Second, tick: 15 * time.Second, judge: 30 * time.Second, life: 30 * time.Minute, write: 10 * time.Second}
}

const (
	// streamRowsMax and streamBytesMax are the bounds of one `rows` event (8.3); what does not fit goes in the next poll.
	streamRowsMax  = 200
	streamBytesMax = 128 << 10
)

// streamResponse is the answer of a stream that was admitted: the place it holds, the first position, and what it needs to run.
type streamResponse struct {
	// ctx is the request's: a client that leaves or a server that shuts down ends the loop.
	ctx     context.Context
	s       *Server
	p       session.Principal
	scope   AnalyticsScope
	q       analytics.LogQuery
	pos     analytics.StreamPos
	release func()
	t       streamTimings
}

var _ gen.StreamAnalyticsLogsResponseObject = (*streamResponse)(nil)

// posID is the `id:` of an event: the last (ingest_seq, row_id) the client has been sent, which Last-Event-ID returns.
func posID(p analytics.StreamPos) string {
	return strconv.FormatUint(p.IngestSeq, 10) + "." + strconv.FormatUint(p.RowID, 10)
}

func parsePosID(s string) (analytics.StreamPos, bool) {
	a, b, ok := strings.Cut(s, ".")
	if !ok {
		return analytics.StreamPos{}, false
	}
	seq, err1 := strconv.ParseUint(a, 10, 64)
	row, err2 := strconv.ParseUint(b, 10, 64)
	if err1 != nil || err2 != nil {
		return analytics.StreamPos{}, false
	}
	return analytics.StreamPos{IngestSeq: seq, RowID: row}, true
}

// StreamAnalyticsLogs is GET /analytics/logs/stream. Everything that can be refused is refused here, before the first byte: the
// filters, the place, the position of the stream. The loop runs in the response, with the place held.
func (s *Server) StreamAnalyticsLogs(ctx context.Context, req gen.StreamAnalyticsLogsRequestObject) (gen.StreamAnalyticsLogsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	pr := req.Params
	q := logParams{pr.EndpointId, pr.ClientId, pr.ProfileId, pr.Action, pr.Protocol, pr.Rcode, pr.Qtype, pr.Filter, pr.Service, pr.Location, pr.Q}.query()
	acc, err := s.an.LoadAccess(ctx, p.TenantID)
	if err != nil {
		return nil, analyticsError(err)
	}
	// The place is taken before anything is read from ClickHouse and given back on every way out but the stream's own end. No
	// waiting: a tenant at its plan's limit is told so (409 realtime_limit) and the page says how many places it may use.
	release, err := s.an.Stream(p.TenantID.String(), acc.MaxRealtime)
	if err != nil {
		return nil, analyticsError(err)
	}
	ok := false
	defer func() {
		if !ok {
			release()
		}
	}()
	scope := s.an.Open(ctx, p.TenantID, acc)
	var pos analytics.StreamPos
	if pr.LastEventID != nil {
		var good bool
		if pos, good = parsePosID(string(*pr.LastEventID)); !good {
			return nil, httpx.BadRequest()
		}
	} else if pos, err = scope.TailHead(ctx); err != nil {
		return nil, analyticsError(err)
	}
	// One poll with the filters before the headers go out, so a filter the reader refuses (a client that is not the tenant's, a
	// search outside the grammar) is an ordinary error answer and not an `end` event. Its rows are not lost: the loop sends them in
	// its first poll, since the position has not moved.
	if _, _, err := scope.Tail(ctx, q, pos, 1); err != nil {
		return nil, analyticsError(err)
	}
	ok = true
	return &streamResponse{ctx: ctx, s: s, p: p, scope: scope, q: q, pos: pos, release: release, t: s.streamT}, nil
}

// VisitStreamAnalyticsLogsResponse implements gen.StreamAnalyticsLogsResponseObject.
func (r *streamResponse) VisitStreamAnalyticsLogsResponse(w http.ResponseWriter) error {
	defer r.release()
	// The server's ReadTimeout and WriteTimeout are the limits of an ordinary request and do not apply to a stream: the read deadline
	// is lifted, and each write below gets a deadline of its own.
	httpx.ClearReadDeadline(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	// Caddy reads this to turn buffering off for the answer.
	h.Set("X-Accel-Buffering", "no")
	httpx.SetWriteWindow(w, r.t.write)
	w.WriteHeader(http.StatusOK)
	ctx := r.ctx
	fl := http.NewResponseController(w)
	send := func(s string) bool {
		httpx.SetWriteWindow(w, r.t.write)
		if _, err := w.Write([]byte(s)); err != nil {
			return false
		}
		err := fl.Flush()
		// A writer that cannot flush (a test recorder behind a wrapper) is not a failed write. ResponseController wraps http.ErrNotSupported,
		// which answers Is(errors.ErrUnsupported); that way the code names no net/http member the capability table would have to list.
		return err == nil || errors.Is(err, errors.ErrUnsupported)
	}
	end := func(reason string) {
		b, _ := json.Marshal(struct {
			Reason string `json:"reason"`
		}{reason})
		send("event: end\ndata: " + string(b) + "\n\n")
	}
	if !send(": ok\n\n") {
		return nil
	}
	poll, tick, judge := time.NewTicker(r.t.poll), time.NewTimer(r.t.tick), time.NewTicker(r.t.judge)
	life := time.NewTimer(r.t.life)
	defer func() { poll.Stop(); tick.Stop(); judge.Stop(); life.Stop() }()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-life.C:
			end("lifetime")
			return nil
		case <-r.s.d.Draining:
			// The server is going down: say so, and the page opens a new stream on the next one.
			end("unavailable")
			return nil
		case <-judge.C:
			alive, err := r.s.sessionAlive(ctx, r.p)
			if err != nil {
				if ctx.Err() == nil {
					end("unavailable")
				}
				return nil
			}
			if !alive {
				end("session")
				return nil
			}
		case <-tick.C:
			if !send("id: " + posID(r.pos) + "\nevent: tick\ndata: {}\n\n") {
				return nil
			}
			tick.Reset(r.t.tick)
		case <-poll.C:
			// The floors and retention are read again on every poll, as an ordinary Activity Log request reads them (T405-r1-4). The
			// hub drops a late row below a Clear's floor only once its maps have the floor, so rows older than the Clear can still be
			// inserted for a while after it; a scope that kept the Access of the stream's opening would show them as new live rows.
			acc, err := r.s.an.LoadAccess(ctx, r.p.TenantID)
			switch {
			case err == nil:
				r.scope = r.s.an.Open(ctx, r.p.TenantID, acc)
			case errors.Is(err, admission.ErrAnalyticsBusy), errors.Is(err, admission.ErrAnalyticsBudget):
				// No Postgres slot now: skip the tick. A poll that could not refresh the floors never runs on the old ones.
				continue
			case ctx.Err() != nil:
				return nil
			default:
				end("unavailable")
				return nil
			}
			rows, _, err := r.scope.Tail(ctx, r.q, r.pos, streamRowsMax)
			switch {
			case err == nil:
			case errors.Is(err, admission.ErrAnalyticsBusy), errors.Is(err, admission.ErrAnalyticsBudget):
				// No turn or no time budget: this tick is skipped and the next one asks again (6.2).
				continue
			case ctx.Err() != nil:
				return nil
			default:
				end("unavailable")
				return nil
			}
			if len(rows) == 0 {
				continue
			}
			body, last := rowsEvent(rows)
			r.pos = analytics.StreamPos{IngestSeq: rows[last].IngestSeq, RowID: rows[last].RowID}
			if !send("id: " + posID(r.pos) + "\nevent: rows\ndata: " + body + "\n\n") {
				return nil
			}
			// A write is a sign of life: the next tick is 15 seconds from it.
			if !tick.Stop() {
				select {
				case <-tick.C:
				default:
				}
			}
			tick.Reset(r.t.tick)
		}
	}
}

// rowsEvent renders the rows of one event, at most streamBytesMax of JSON, and says the index of the last row that fit. At least one
// row always goes, so a row can never stall the stream.
func rowsEvent(rows []analytics.LogRow) (data string, last int) {
	var sb strings.Builder
	sb.WriteString(`{"rows":[`)
	size := sb.Len()
	for i, row := range rows {
		b, err := json.Marshal(logRowOut(row))
		if err != nil {
			continue
		}
		if i > 0 && size+len(b)+2 > streamBytesMax {
			break
		}
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.Write(b)
		size = sb.Len()
		last = i
	}
	sb.WriteString("]}")
	return sb.String(), last
}

// sessionAlive judges the session of a stream again: it is live by the rule of the session list, it still holds the cookie the stream was
// opened with, and its tenant is active. It slides
// nothing, so a page left open does not keep a session alive. A read that fails is an error, and the stream ends, because a stream
// that cannot show its session is still valid must not run on trust.
func (s *Server) sessionAlive(ctx context.Context, p session.Principal) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	release, err := s.an.Postgres(ctx, p.TenantID.String())
	if err != nil {
		return false, err
	}
	defer release()
	alive := false
	err = s.d.Store.WithTenant(ctx, p.TenantID, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		live, err := tx.SessionLive(p.SessionID, s.now())
		if err != nil {
			return err
		}
		// A rotation of the cookie (a password change, a phone change, a reauth) keeps the session id and its revoked_at, and every
		// ordinary request with the old cookie is answered session_expired from then on. The stream holds the cookie it was opened
		// with, so it must end the same way: a stolen cookie that the person has just cut off would otherwise go on receiving the
		// tenant's live DNS log until the 30 minutes were up (C12-r2-4).
		holds, err := tx.SessionHoldsCookie(p.SessionID, p.CookieHash)
		if err != nil {
			return err
		}
		status, err := tx.TenantStatus()
		if err != nil {
			return err
		}
		alive = live && holds && status == "active"
		return nil
	})
	return alive, err
}
