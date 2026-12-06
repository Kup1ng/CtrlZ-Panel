package httpx

import (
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

// rawBodyReadWindow is how long one chunk may take to arrive once its request has passed the gates. The server's ReadTimeout (15 s, counted from
// the start of the request) would need about 70 KB/s sustained for 1 MiB, which a throttled mobile link does not give, and every retry would fail
// the same way. The window is set only for a request that has a session, so an anonymous client cannot hold a connection longer than the
// server's own timeout allows (O13-r1-15).
const rawBodyReadWindow = 2 * time.Minute

// setRawReadWindow moves the read deadline of the connection under w to rawBodyReadWindow from now. It does nothing where the writer cannot move
// a deadline (a test recorder), and the request is then read with the server's own.
func setRawReadWindow(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetReadDeadline(connNow().Add(rawBodyReadWindow))
}
