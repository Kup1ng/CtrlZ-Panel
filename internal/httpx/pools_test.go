package httpx_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The pools of p5-analytics 6.2 (x-ctrlz-pool), through the real pipeline and the real tenant document: an analytics or stream
// operation takes no ordinary turn, and the export is a heavy operation of the place pool.

const (
	summaryPath = "/api/v1/analytics/summary?from=1700000000&to=1700003600"
	exportPath  = "/api/v1/analytics/logs/export?from=1700000000&to=1700003600"
	streamPath  = "/api/v1/analytics/logs/stream"
)

func analyticsGet(path, cookie string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = host
	r.AddCookie(&http.Cookie{Name: "sid", Value: cookie})
	return r
}

// addAnalyticsStubs puts a stub under the three routes the rig does not know. calls counts how often a handler ran.
func addAnalyticsStubs(rig *heavyRig) {
	stub := func(w http.ResponseWriter, r *http.Request) {
		rig.reached.Add(1)
		if rig.handler != nil {
			rig.handler(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	rig.built.Router.With(rig.built.PerOp).Get("/v1/analytics/summary", stub)
	rig.built.Router.With(rig.built.PerOp).Get("/v1/analytics/logs/export", stub)
	rig.built.Router.With(rig.built.PerOp).Get("/v1/analytics/logs/stream", stub)
}

// TestAnalyticsOperationsTakeNoOrdinaryTurn: a tenant whose one ordinary turn is held (by a stalled ordinary request) still gets
// its statistics and its stream, because the reader takes the analytics turn itself; an ordinary request of the same tenant waits
// and is refused. This is what stops a page of slow ClickHouse statements from filling the connections of the 8 ordinary turns.
func TestAnalyticsOperationsTakeNoOrdinaryTurn(t *testing.T) {
	rig := newHeavyRig(t, admission.Config{OrdinaryTenant: 1, OrdinaryWait: 50 * time.Millisecond})
	addAnalyticsStubs(rig)
	inside := make(chan struct{}, 1)
	release := make(chan struct{})
	rig.ordinary = func(w http.ResponseWriter, r *http.Request) {
		inside <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}
	done := make(chan struct{})
	go func() { defer close(done); serve(rig.h, jobGet("t1-a")) }()
	<-inside
	for _, path := range []string{summaryPath, streamPath} {
		if w := serve(rig.h, analyticsGet(path, "t1-b")); w.Code != http.StatusOK {
			t.Fatalf("%s with the ordinary turn of the tenant held: %d %s", path, w.Code, w.Body)
		}
	}
	if w := serve(rig.h, jobGet("t1-c")); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"server_busy"`) {
		t.Fatalf("an ordinary request of the same tenant: %d %s, want 503 server_busy", w.Code, w.Body)
	}
	close(release)
	<-done
}

// TestAnExportIsAHeavyOperationOfThePlacePool: the export holds the tenant's one place like an Import, so a second export of the
// tenant, from another session, is 503 server_busy while the first runs, and another tenant's is served. It is not of the
// bulk-write class, so no day token of that class is spent.
func TestAnExportIsAHeavyOperationOfThePlacePool(t *testing.T) {
	rig := newHeavyRig(t, admission.Config{})
	addAnalyticsStubs(rig)
	inside := make(chan struct{}, 1)
	release := make(chan struct{})
	rig.handler = func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/analytics/logs/export") {
			w.WriteHeader(http.StatusOK)
			return
		}
		inside <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "text/csv")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("time\r\n"))
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- serve(rig.h, analyticsGet(exportPath, "t1-a")) }()
	select {
	case <-inside:
	case w := <-first:
		t.Fatalf("the first export was answered before its handler ran: %d %s", w.Code, w.Body)
	case <-time.After(10 * time.Second):
		t.Fatal("the handler of the first export never ran")
	}
	if places, _ := rig.adm.Held(); places != 1 {
		t.Fatalf("an export in its work holds %d places, want 1", places)
	}
	if w := serve(rig.h, analyticsGet(exportPath, "t1-b")); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"server_busy"`) {
		t.Fatalf("a second export of the tenant: %d %s, want 503 server_busy", w.Code, w.Body)
	}
	if n := rig.remainingDay(t, "t1"); n != 200 {
		t.Fatalf("the bulk-write day budget of the tenant has %d tokens left, want 200: an export does not spend it", n)
	}
	close(release)
	w := testwait.Receive(t, first, 5*time.Second, "the export's answer")
	if w.Code != http.StatusOK || w.Body.String() != "time\r\n" || w.Header().Get("Content-Type") != "text/csv" {
		t.Fatalf("the export: %d %q %q", w.Code, w.Body, w.Header().Get("Content-Type"))
	}
	if places, pool := rig.adm.Held(); places != 0 || pool != 0 {
		t.Fatalf("%d places and %d bytes are still held after the export", places, pool)
	}
}
