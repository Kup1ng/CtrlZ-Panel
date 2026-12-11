package httpx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

const chunkKey = "PUT /bundle-uploads/{id}/chunks/{n}"

// neverRead is a body that fails the test when it is read: the raw check must not touch the bytes of a chunk (p6-ops 10.1).
type neverRead struct{ t *testing.T }

func (n neverRead) Read([]byte) (int, error) {
	n.t.Helper()
	n.t.Error("CheckRaw read the body")
	return 0, errors.New("read")
}

func rawRequest(t *testing.T, body io.Reader, ctype, id, n string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/x", body)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", id)
	rc.URLParams.Add("n", n)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
}

func TestCheckRawValidatesTheParametersAndNeverReadsTheBody(t *testing.T) {
	v, err := NewValidator(api.Admin())
	if err != nil {
		t.Fatal(err)
	}
	const id = "0192f0a0-0000-7000-8000-000000000001"
	if e := v.CheckRaw(rawRequest(t, neverRead{t}, "application/octet-stream", id, "0"), chunkKey); e != nil {
		t.Fatalf("a good chunk request: %v", e)
	}
	// The media type may carry a parameter; any other type, or none, is refused.
	if e := v.CheckRaw(rawRequest(t, neverRead{t}, "application/octet-stream; charset=binary", id, "7"), chunkKey); e != nil {
		t.Fatalf("a media type with a parameter: %v", e)
	}
	for name, r := range map[string]*http.Request{
		"json":          rawRequest(t, neverRead{t}, "application/json", id, "0"),
		"no media type": rawRequest(t, neverRead{t}, "", id, "0"),
		"no body":       rawRequest(t, http.NoBody, "application/octet-stream", id, "0"),
		"a bad id":      rawRequest(t, neverRead{t}, "application/octet-stream", "not-a-uuid", "0"),
		"a negative n":  rawRequest(t, neverRead{t}, "application/octet-stream", id, "-1"),
		"a text n":      rawRequest(t, neverRead{t}, "application/octet-stream", id, "one"),
		"n over 255":    rawRequest(t, neverRead{t}, "application/octet-stream", id, "256"),
	} {
		if e := v.CheckRaw(r, chunkKey); e == nil || e.Status >= 500 {
			t.Errorf("%s: %v, want a refusal of the client", name, e)
		}
	}
}

func TestOnlyTheUploadRateClassIsARawBodyOperation(t *testing.T) {
	ops, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	raw := 0
	for _, op := range ops {
		if !isRawBody(op) {
			if op.MaxBody > BulkThreshold {
				t.Errorf("%s: a body above the bulk threshold outside the raw kind", op.Key())
			}
			continue
		}
		raw++
		if d := rawBodyDefect(op); d != "" {
			t.Errorf("%s: %s", op.Key(), d)
		}
		if op.Key() != chunkKey {
			t.Errorf("%s is raw: only the chunk route is", op.Key())
		}
	}
	if raw != 1 {
		t.Fatalf("%d raw-body operations, want 1", raw)
	}
}

func TestRawBodyDefectNamesWhatIsWrong(t *testing.T) {
	ok := apispec.Operation{ID: "x", Method: http.MethodPut, Rate: ratelimit.AdminUpload, MaxBody: RawBodyLimit, Auth: apispec.AdminFresh}
	if d := rawBodyDefect(ok); d != "" {
		t.Fatalf("a good operation: %s", d)
	}
	for name, mutate := range map[string]func(*apispec.Operation){
		"a body of 2 MiB": func(o *apispec.Operation) { o.MaxBody = 2 << 20 },
		"no session":      func(o *apispec.Operation) { o.Auth = apispec.None },
	} {
		o := ok
		mutate(&o)
		if rawBodyDefect(o) == "" {
			t.Errorf("%s was accepted", name)
		}
	}
}

// deadlineRecorder is a ResponseWriter whose connection deadline can be read back.
type deadlineRecorder struct {
	http.ResponseWriter
	read, write time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error  { d.read = t; return nil }
func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error { d.write = t; return nil }

// O13-r1-15, r3-1: a chunk of 1 MiB must not have to arrive inside the server's 15 s ReadTimeout, and each read gets the idle bound and no more.
//
// Fails if: limitRawBody sets no write deadline that outlasts the slowest chunk, or no read deadline, or a read deadline past the idle bound.
func TestRawBodyGetsTheEarnedReadDeadlineAndALongWriteDeadline(t *testing.T) {
	d := &deadlineRecorder{ResponseWriter: httptest.NewRecorder()}
	r := httptest.NewRequest(http.MethodPut, "/x", strings.NewReader(strings.Repeat("a", 100<<10)))
	before := time.Now()
	limitRawBody(d, r, rawBodyPace())
	if _, err := io.ReadAll(r.Body); err != nil {
		t.Fatal(err)
	}
	// Every read set the deadline to the idle bound: a body that arrives at once earns more than that, and the earlier of the two wins.
	if left := d.read.Sub(before); left < readBase-time.Second || left > readBase+5*time.Second {
		t.Fatalf("the last read deadline is %v from the start, not about the idle bound of %v", left, readBase)
	}
	// The answer to a chunk that took the whole earned time must still be writable (O13-r2-3): 15 s and 32 s earned, and the margin.
	if left, want := d.write.Sub(before), readBase+32*time.Second+writeBase; left < want-time.Second {
		t.Fatalf("the write deadline is %v from the start, less than the %v the slowest chunk needs", left, want)
	}
	// A writer that cannot move a deadline is left alone, and a request without a body is not wrapped.
	rec := httptest.NewRequest(http.MethodPut, "/x", strings.NewReader("abc"))
	limitRawBody(httptest.NewRecorder(), rec, rawBodyPace())
	if b, err := io.ReadAll(rec.Body); err != nil || string(b) != "abc" {
		t.Fatalf("a body read through a writer that cannot move a deadline: %q, %v", b, err)
	}
	empty, _ := http.NewRequest(http.MethodPut, "/x", http.NoBody)
	limitRawBody(d, empty, rawBodyPace())
	if empty.Body != http.NoBody {
		t.Fatal("a request without a body was wrapped")
	}
}

// rawServer runs a real http.Server with the given timeouts and a handler that reads a body the way a chunk route does; limit says whether the
// handler moves the deadlines as the pipeline does for a raw-body route. It returns a connection to it and the handler's outcome.
func rawServer(t *testing.T, readTimeout, writeTimeout time.Duration, limit bool, pace rawPace) (net.Conn, <-chan error) {
	t.Helper()
	ended := make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limit {
			limitRawBody(w, r, pace)
		}
		b, err := io.ReadAll(r.Body)
		ended <- err
		if err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		_, _ = w.Write([]byte("got " + string(b)))
	})
	srv := &http.Server{Handler: h, ReadTimeout: readTimeout, WriteTimeout: writeTimeout}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn, ended
}

// O13-r2-3: a chunk that arrives after the server's ReadTimeout and WriteTimeout must be read, counted and answered. This runs a real
// http.Server with those two timeouts scaled down to 150 ms and 300 ms and a client that sends the body in two parts, the second one after the
// ReadTimeout has passed (the wait is the condition that the clock has passed it).
//
// Fails if: the read deadline or the write deadline is not moved (the body is cut, or the 200 cannot be written).
func TestSlowChunkIsReadAndAnsweredPastTheServersTimeouts(t *testing.T) {
	run := func(t *testing.T, limit bool) string {
		conn, _ := rawServer(t, 150*time.Millisecond, 300*time.Millisecond, limit, rawPace{base: 3 * time.Second, writeMargin: time.Second})
		start := time.Now()
		_, _ = io.WriteString(conn, "PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc")
		testwait.Until(t, 5*time.Second, "the ReadTimeout of the server to have passed", func() bool { return time.Since(start) > 400*time.Millisecond })
		_, _ = io.WriteString(conn, "def")
		out, _ := io.ReadAll(conn)
		return string(out)
	}
	t.Run("with the deadlines moved", func(t *testing.T) {
		out := run(t, true)
		if !strings.Contains(out, "200 OK") || !strings.Contains(out, "got abcdef") {
			t.Fatalf("the slow chunk was not answered: %q", out)
		}
	})
	// The control: the same request under the server's own timeouts fails, so the test above proves the deadlines and not a lenient server.
	t.Run("without them the server's timeouts cut it", func(t *testing.T) {
		out := run(t, false)
		if strings.Contains(out, "got abcdef") {
			t.Fatalf("the control was answered, so the test proves nothing: %q", out)
		}
	})
}

// O13-r3-1: a connection that stops without a close ends the read at the idle bound, however much time the bytes it already sent have earned, so the
// chunk slot of the upload is free for the resend. The client sends 256 KiB at once (earning 8 s more than the base) and then nothing.
//
// Fails if: the read deadline is the earned total or a fixed window, which would hold the handler for the 8.3 s or longer.
func TestStalledChunkEndsAtTheIdleBoundNotTheEarnedTotal(t *testing.T) {
	conn, ended := rawServer(t, time.Minute, time.Minute, true, rawPace{base: 300 * time.Millisecond, writeMargin: time.Second})
	_, _ = io.WriteString(conn, "PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 300000\r\n\r\n")
	_, _ = conn.Write(make([]byte, 256<<10))
	err := testwait.Receive(t, ended, 4*time.Second, "the handler to give up a stalled body")
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the stalled body ended with %v, not a read timeout", err)
	}
}

// O13-r4-1: the chunk handler makes one more read after the bytes it wants (it looks for a body longer than the chunk). Go's server starts a
// background read of the connection when the body hits EOF, with the read deadline cleared; a deadline set on the connection after that point times
// the background read out, and the server cancels the request context before the chunk is counted. The pace is scaled to 200 ms, the handler reads
// to EOF, reads once more, waits three times the idle bound and then looks at the context.
//
// Fails if: a read after EOF moves the read deadline, which cancels the request context once the idle bound has passed.
func TestReadAfterEOFDoesNotCancelTheRequestContext(t *testing.T) {
	ctxErr := make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limitRawBody(w, r, rawPace{base: 200 * time.Millisecond, writeMargin: time.Second})
		if _, err := io.ReadAll(r.Body); err != nil {
			ctxErr <- err
			return
		}
		var extra [1]byte
		if n, err := r.Body.Read(extra[:]); n != 0 || err != io.EOF {
			ctxErr <- errors.New("the read after EOF did not answer EOF")
			return
		}
		at := time.Now()
		testwait.Until(t, 5*time.Second, "three idle bounds to have passed since the read after EOF", func() bool { return time.Since(at) > 600*time.Millisecond })
		ctxErr <- r.Context().Err()
	})
	srv := &http.Server{Handler: h, ReadTimeout: time.Minute, WriteTimeout: time.Minute}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	// The whole body is sent and the client then waits for the answer, as Caddy does.
	_, _ = io.WriteString(conn, "PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc")
	if err := testwait.Receive(t, ctxErr, 8*time.Second, "the handler to report its context"); err != nil {
		t.Fatalf("the request context was cancelled after the body was read: %v", err)
	}
}
