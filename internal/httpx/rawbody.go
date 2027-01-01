package httpx

import (
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// RawBodyLimit is the one cap of the raw-body operation kind (p6-ops 10.1): a chunk of a bundle upload is 1 MiB. The kind is named by the
// rate class AdminUpload, and the document must give the operation exactly this x-ctrlz-max-body, so the number is written once here and the
// start-up check refuses a document that disagrees.
const RawBodyLimit = 1 << 20

// isRawBody says an operation takes its body as raw bytes. It is a property of the rate class and not of a flag of its own, so a route cannot
// have the kind without the 1200 a minute that pays for it, and no other class can reach the limit above 64 KiB.
func isRawBody(op apispec.Operation) bool { return op.Rate == ratelimit.AdminUpload }

// rawBodyDefect names what is wrong with an operation of the raw kind, for Build.
func rawBodyDefect(op apispec.Operation) string {
	switch {
	case !op.Auth.NeedsSession():
		return "a raw-body operation has no session: " + op.ID
	case op.MaxBody != RawBodyLimit:
		return "a raw-body operation must carry x-ctrlz-max-body " + "1048576: " + op.ID
	}
	return ""
}

// CheckRaw is Check for a raw-body operation: the path and query go through the library as always, but the body is neither read nor
// decoded, so a 1 MiB chunk is never held in memory by the check and need not be UTF-8. The handler reads it from the connection with a
// small buffer. The media type must be application/octet-stream and nothing else, and a body must be there.
func (v *Validator) CheckRaw(r *http.Request, key string) *Error {
	route, params, e := v.prepare(r, key)
	if e != nil {
		return e
	}
	if e := v.validate(r, route, params, true); e != nil {
		return e
	}
	if mt, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(strings.ToLower(mt)) != "application/octet-stream" {
		return BadRequest()
	}
	if r.Body == nil || r.Body == http.NoBody {
		return BadRequest()
	}
	return nil
}

// rawPace is the clock of one chunk: the idle bound and the margin the answer is given. It is a value, not two constants, so that a test can run the
// real server with a window scaled down to milliseconds.
type rawPace struct {
	// base is the idle bound and the start of the earned time (spool.go readBase).
	base time.Duration
	// writeMargin is what the write deadline gets after the slowest chunk the read deadline allows.
	writeMargin time.Duration
}

// rawBodyPace is the pace of the one raw-body operation. A chunk of 1 MiB gets the earned deadline of the heavy path (spool.go): readBase plus one second
// for every 32 KiB received, so 47 s at the most, and about 32 KB/s is the slowest link that passes. The server's own ReadTimeout (15 s from the start
// of the request) would need 70 KB/s and every retry of a throttled phone would fail the same way (O13-r1-15, r2-3). The edge allows the same pace
// (read_body and read_body_idle of the global block of deploy/compose/caddy/Caddyfile): Caddy has no per-route read window, so its one pace is set
// to this one (O13-r3-3). It is a function and not a variable so that the package holds no mutable state.
func rawBodyPace() rawPace { return rawPace{base: readBase, writeMargin: writeBase} }

// limitRawBody gives the body of a raw-body request its earned read deadline and the connection a write deadline that outlasts the slowest chunk. Go counts
// WriteTimeout (30 s) from the end of the header read, so a chunk that arrives in 31 s to 47 s would be stored and counted and its 200 could not be
// written, and the client's resend would answer chunk_order (O13-r2-3). It runs only for a request that has passed the gates and has a session, so an
// anonymous client keeps the server's own timeouts (O13-r1-15). A writer that cannot move a deadline (a test recorder) is left to the server's own.
func limitRawBody(w http.ResponseWriter, r *http.Request, p rawPace) {
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	rc := http.NewResponseController(w)
	start := connNow()
	_ = rc.SetWriteDeadline(earnedDeadline(start, p.base, RawBodyLimit).Add(p.writeMargin))
	r.Body = &earnedBody{body: r.Body, setRead: rc.SetReadDeadline, start: start, base: p.base}
}

// earnedBody sets the read deadline before every read: the earlier of the idle bound (now plus base) and the earned total (start plus base plus
// one second for each 32 KiB so far). So a connection that stops without a FIN or RST ends the read base after its last byte, which frees the one
// chunk slot of the upload for the client's resend (O13-r3-1), and a trickle that earns nothing is cut at the total.
//
// It is a plain struct with an explicit Read and Close and not one that embeds the body: the lint of the network cut takes a struct with an embedded
// interface of a package it does not load for a possible address. The deadline is held as a function so that the type of the controller is not named.
type earnedBody struct {
	body    io.ReadCloser
	setRead func(time.Time) error
	start   time.Time
	base    time.Duration
	n       int64
	// err is the first error the body returned, io.EOF included. Once it is set no deadline is moved: after EOF Go's server starts a background
	// read of the connection with the deadline cleared, and a deadline set on it by the extra read of the chunk handler would time that read out and
	// cancel the request context before the chunk is counted (O13-r4-1).
	err error
}

func (b *earnedBody) Close() error { return b.body.Close() }

func (b *earnedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	d := earnedDeadline(b.start, b.base, b.n)
	if idle := connNow().Add(b.base); idle.Before(d) {
		d = idle
	}
	_ = b.setRead(d)
	n, err := b.body.Read(p)
	b.n += int64(n)
	b.err = err
	return n, err
}
