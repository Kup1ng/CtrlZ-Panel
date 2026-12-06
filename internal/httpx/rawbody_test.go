package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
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
	read time.Time
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error { d.read = t; return nil }

// O13-r1-15: a chunk of 1 MiB must not have to arrive inside the server's 15 s ReadTimeout.
//
// Fails if: setRawReadWindow sets no deadline, or one shorter than a minute.
func TestRawBodyGetsALongerReadWindowThanTheServersTimeout(t *testing.T) {
	d := &deadlineRecorder{ResponseWriter: httptest.NewRecorder()}
	before := time.Now()
	setRawReadWindow(d)
	if left := d.read.Sub(before); left < time.Minute || left > 5*time.Minute {
		t.Fatalf("the read deadline is %v from now", left)
	}
	// A writer that cannot move a deadline is left alone.
	setRawReadWindow(httptest.NewRecorder())
}
