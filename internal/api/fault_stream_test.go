package api

import (
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// P5 11.5 item 9: the api is restarted while every Real-Time place of a tenant is taken. Each stream is told why it ends and where to
// resume, every place is free at once, and every client that resumes with its last position gets the rows it missed and no 409
// realtime_limit, all together. A place that a restart did not give back would show here as a refusal of the first client to return.
func TestEveryStreamResumesAfterARestartWithAllPlacesTakenAndNoPlaceIsLeftHeld(t *testing.T) {
	const places = 3
	r := newAnalyticsRig(t)
	f := r.f
	A := f.env.A
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: places, IngestState: "ok"}

	draining := make(chan struct{})
	f.deps.Draining = draining
	f.setLimiter(f.deps.Limiter)
	f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: time.Hour, judge: time.Hour, life: time.Hour, write: 5 * time.Second}
	ended := make(chan *resp, places)
	for i := 0; i < places; i++ {
		go func() { ended <- r.a.get("/analytics/logs/stream") }()
	}
	testWait(t, "every place is held", func() bool { return r.an.Streams(A.Tenant.String()) == places })
	// With every place taken, one more is refused: the limit is real, so the free places below are a result.
	r.a.get("/analytics/logs/stream").want(409, "realtime_limit")

	// The restart: the server drains, and every stream ends with its reason.
	close(draining)
	for i := 0; i < places; i++ {
		select {
		case end := <-ended:
			if !strings.Contains(string(end.Body), "event: end") || !strings.Contains(string(end.Body), `"unavailable"`) {
				t.Errorf("a stream of the drained server did not end with its reason: %s", end.Body)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a stream outlived the drain")
		}
	}
	if n := r.an.Streams(A.Tenant.String()); n != 0 {
		t.Fatalf("%d places are still held after every stream ended", n)
	}

	// The new process. A row arrived while the clients were reconnecting; each client resumes from the last position it was sent
	// (the first row of the tenant, seq 10 and row 11), and all of them resume at the same moment.
	r.an.mu.Lock()
	r.an.rows[A.Tenant] = append(r.an.rows[A.Tenant], logRow(A.Tenant, "while-away.example.com", 13, 4))
	r.an.mu.Unlock()
	f.deps.Draining = make(chan struct{})
	f.setLimiter(f.deps.Limiter)
	f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: 400 * time.Millisecond, judge: 100 * time.Millisecond, life: time.Second, write: 5 * time.Second}
	resumed := make(chan *resp, places)
	for i := 0; i < places; i++ {
		go func() {
			resumed <- r.a.do("GET", "/analytics/logs/stream", nil, map[string]string{"Last-Event-ID": "10.11"})
		}()
	}
	for i := 0; i < places; i++ {
		select {
		case got := <-resumed:
			if got.Code != 200 {
				t.Fatalf("a client that resumed after the restart was answered %d: %s", got.Code, got.Body)
			}
			body := string(got.Body)
			if !strings.Contains(body, "while-away.example.com") || strings.Contains(body, "only-a.example.com") {
				t.Errorf("the resumed stream is missing the row that arrived while the client was away, or repeats one it had: %s", body)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a resumed stream never ended")
		}
	}
	if n := r.an.Streams(A.Tenant.String()); n != 0 {
		t.Errorf("%d places held after the resumed streams ended", n)
	}
}
