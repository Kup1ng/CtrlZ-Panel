package lint_test

// P5 11.2 A6, the names: a canary domain goes through search, export, the Real-Time stream, the filter preview, the Domain Test and a
// refused batch, on the real ClickHouse and the real Postgres, with the real api, hub writer, hub Domain Test service and worker. Then
// ClickHouse is broken under them, so that the error paths run with the name in hand too. After all of it the name is searched for in
// what the three services logged, in the alerts, in the server logs of both databases and in every row of every Postgres table. The two
// tables the spec gives a user's domain to (domain_tests, 10; filter_preview_results, 9) must hold it, which is also the proof that the
// name did get through; no other place may.
//
// It needs Docker and runs on GitHub only (D69). Mutations (mutants.yaml): the api logs the name of a Domain Test; the hub logs the
// name of a row it refuses; the worker logs the result of a preview.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubdomtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubingest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/batchjobs"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/preview"
)

// lockedLog is the log of one service, written by its goroutines and read by the test.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// logger takes every level: a name logged at Debug is as logged as one at Error once an operator turns Debug on.
func (l *lockedLog) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// nameForms is every way the label of a canary name can be written by what a service does with a name it holds as text or as wire
// bytes: the text, hex (a bytea in a row), the decimal list of %v, and the three alignments of base64 (a []byte in a JSON log).
func nameForms(label string) []string {
	b := []byte(label)
	forms := []string{label, hex.EncodeToString(b), strings.Trim(fmt.Sprint(b), "[]")}
	for off := range 3 {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, off), b...))
		// The leading characters depend on the bytes before the label, the last four on those after it.
		forms = append(forms, enc[(off*4+2)/3:len(enc)-4])
	}
	return forms
}

// findName returns the form of the label that text holds, or "". The text and hex forms are matched without regard to case.
func findName(text, label string) string {
	lower := strings.ToLower(text)
	for i, f := range nameForms(label) {
		if i < 2 && strings.Contains(lower, strings.ToLower(f)) || i >= 2 && strings.Contains(text, f) {
			return f
		}
	}
	return ""
}

// The search above is what every "no name" below rests on, so it is shown each way of writing a name that a log can use.
func TestTheNameSearchSeesEveryForm(t *testing.T) {
	const label = "zzcanary0123456789abcdef"
	n := names.MustString(label + ".example")
	wire := n.Wire()
	for what, logIt := range map[string]func(*slog.Logger){
		"the text":                       func(l *slog.Logger) { l.Info("x", "q", label+".example") },
		"the text in upper case":         func(l *slog.Logger) { l.Info("x", "q", strings.ToUpper(label)) },
		"the wire bytes (base64)":        func(l *slog.Logger) { l.Info("x", "q", wire) },
		"bytes one byte off (base64)":    func(l *slog.Logger) { l.Info("x", "q", append([]byte{1}, wire...)) },
		"bytes two bytes off (base64)":   func(l *slog.Logger) { l.Info("x", "q", append([]byte{1, 2}, wire...)) },
		"the wire bytes in hex":          func(l *slog.Logger) { l.Info("x", "q", hex.EncodeToString(wire)) },
		"the wire bytes as a %v list":    func(l *slog.Logger) { l.Info("x", "q", fmt.Sprint(wire)) },
		"inside an error of the message": func(l *slog.Logger) { l.Info("query failed: WHERE q = '" + label + "'") },
	} {
		var log lockedLog
		logIt(log.logger())
		if findName(log.String(), label) == "" {
			t.Errorf("%s: the search does not see it in %s", what, log.String())
		}
	}
	var log lockedLog
	log.logger().Info("a ClickHouse call failed", "error_class", "server", "rows", 2)
	if f := findName(log.String(), label); f != "" {
		t.Errorf("a line with no name is found to hold %q", f)
	}
}

// oneEndpointMaps and oneEndpointView are what the hub knows: one Endpoint of one active tenant, served by one node at level Full.
type oneEndpointMaps struct{ ep, tenant, node uuid.UUID }

func (m oneEndpointMaps) ReadMaps(context.Context) (*hubingest.Maps, error) {
	return hubingest.NewMaps(time.Now(), map[uuid.UUID]uuid.UUID{m.ep: m.tenant},
		map[uuid.UUID]hubingest.TenantInfo{m.tenant: {Status: "active", RawRetentionDay: 7, AggMonths: 12, LogRowsPerDay: 1_000_000}},
		map[uuid.UUID]string{m.node: "active"}, nil), nil
}

type oneEndpointView struct{ ep, node uuid.UUID }

func (v oneEndpointView) Allowed(ep, node uuid.UUID, _ time.Time) bool {
	return ep == v.ep && node == v.node
}
func (v oneEndpointView) NodeInPair(node uuid.UUID, _ time.Time) bool { return node == v.node }
func (v oneEndpointView) Level(ep uuid.UUID, _ []byte) (commonv1.AnalyticsLevel, bool) {
	return commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL, ep == v.ep
}
func (v oneEndpointView) TopLevel(ep uuid.UUID) (commonv1.AnalyticsLevel, bool) {
	return commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL, ep == v.ep
}
func (v oneEndpointView) Restarted(time.Time) (time.Time, bool) { return time.Time{}, false }

// spareDisk answers the writer's disk question: a runner's own disk may be nearly full, which would cut rows for no reason of this test.
type spareDisk struct{ hubingest.Sink }

func (spareDisk) DiskFreePct(context.Context) (int, error) { return 80, nil }

// domainNode is the hub's Domain Test stream to the one node: what the hub sends arrives on sent.
type domainNode struct {
	id   uuid.UUID
	sent chan *hubv1.HubMessage
}

func (n domainNode) Has(node uuid.UUID) bool { return node == n.id }
func (n domainNode) Send(_ uuid.UUID, m *hubv1.HubMessage) bool {
	select {
	case n.sent <- m:
		return true
	default:
		return false
	}
}
func (n domainNode) Route(uuid.UUID) []uuid.UUID { return []uuid.UUID{n.id} }
func (domainNode) Held() bool                    { return true }

// canaryCatalog lists the canary name in the strict mode of ads-trackers and nothing anywhere else, so that switching the filter off
// changes the answer for that name and the preview's result names it.
type canaryCatalog struct {
	strict uint32
	name   string
}

func (c canaryCatalog) Open(_ context.Context, _ store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, func(), error) {
	tables := map[uint32]*gtable.Table{}
	for _, w := range wires {
		var es []gtable.Entry
		if w == c.strict {
			n := names.MustString(c.name)
			es = append(es, gtable.Entry{Name: append([]byte(nil), n.Wire()...)})
		}
		data, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 3, Key: [16]byte{1}, Entries: es}).Build()
		if err != nil {
			return nil, nil, err
		}
		if tables[w], err = gtable.Open(data); err != nil {
			return nil, nil, err
		}
	}
	cat, err := policy.NewCatalog(nil, tables, nil, nil, policy.Rewrite{})
	if err != nil {
		return nil, nil, err
	}
	set, err := policy.NewCatalogSet(cat)
	// The tables are on the heap, so there is nothing to let go of.
	return set, func() {}, err
}

// runUntilCleanup starts a service loop and stops it, and waits for it, before the test's stores close.
func runUntilCleanup(t *testing.T, parent context.Context, run func(context.Context)) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() { defer close(done); run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		testwait.Receive(t, done, time.Minute, "a service loop to stop")
	})
	t.Cleanup(stop)
	return stop
}

func TestNoUsersDomainInLogsAuditRiverOrAlerts(t *testing.T) {
	lab := newClickHouseLab(t)
	files := map[string][]byte{}
	pw := map[string]string{}
	for _, u := range chUserNames {
		pw[u] = "Pw" + uuid.NewString() + "-" + u
		files[u] = []byte(pw[u] + "\n")
	}
	chName := lab.runWith(files, false, true)
	for _, u := range chUserNames {
		lab.wantReady(chName, "ctrlz_"+u, pw[u])
	}
	addr := lab.nativeAddr(chName)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: secret.New(pw["migrator"])})
	defer func() { _ = mdb.Close() }()
	if _, err := migrate.UpAnalytics(ctx, mdb); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	mig := chConn(t, addr, "ctrlz_migrator", pw["migrator"])

	cluster, err := testpg.Start(ctx)
	if err != nil {
		t.Fatalf("Postgres: %v", err)
	}
	t.Cleanup(func() {
		tctx, tcancel := context.WithTimeout(context.Background(), time.Minute)
		defer tcancel()
		_ = cluster.Terminate(tctx)
	})
	env := authtest.New(t, cluster)
	A := env.A
	node := uuid.MustParse("00000000-0000-7000-8000-0000000000c1") // a node of the seed
	env.Exec(t, `UPDATE ctrlz.endpoints SET analytics_level = 'full' WHERE tenant_id = $1`, A.Tenant)
	// The seed's floor would hide the rows, its queued preview and test would take the tenant's places, and its queued import would
	// change the profile under the preview.
	env.Exec(t, `DELETE FROM ctrlz.analytics_read_floors`)
	env.Exec(t, `DELETE FROM ctrlz.filter_preview_results`)
	env.Exec(t, `UPDATE ctrlz.filter_preview_jobs SET status = 'done'`)
	env.Exec(t, `DELETE FROM ctrlz.domain_tests`)
	env.Exec(t, `DELETE FROM ctrlz.batch_jobs`)
	env.Exec(t, `DELETE FROM ctrlz.job_outbox`)

	label := "zzcanary" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	domain := label + ".example"
	var apiLog, hubLog, workerLog lockedLog

	// The hub: the writer of the log and the Domain Test service.
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := hubingest.OpenCH(addr, "ctrlz_ingest", pw["ingest"])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	hubStore := env.DB.Store(ctx, t, store.RoleHub)
	holder := hubingest.NewHolder(oneEndpointMaps{ep: A.Endpoint, tenant: A.Tenant, node: node}, time.Now)
	if err := holder.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	var alertMu sync.Mutex
	var alerts strings.Builder
	in, err := hubingest.New(hubingest.Config{
		Dir: t.TempDir(), SpoolKey: secret.NewBytes(key.Bytes()), Sink: spareDisk{sink}, DB: hubStore, Maps: holder,
		View: oneEndpointView{ep: A.Endpoint, node: node}, Now: time.Now, Log: hubLog.logger(),
		Raise: func(sev string, kind store.HubAlertKind, params map[string]string) bool {
			alertMu.Lock()
			defer alertMu.Unlock()
			fmt.Fprintln(&alerts, sev, kind, params)
			return true
		},
		DiskFree:  func(string) float64 { return 0.9 },
		PieceIdle: 100 * time.Millisecond, RetryMin: 10 * time.Millisecond, RetryMax: 100 * time.Millisecond, StateEvery: time.Second,
		DropAfterTries: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	stopHub := runUntilCleanup(t, ctx, in.Run)
	testwait.Until(t, time.Minute, "the hub writer's gate", in.Gate)

	dn := domainNode{id: node, sent: make(chan *hubv1.HubMessage, 4)}
	domtest := hubdomtest.New(hubdomtest.Config{Store: hubStore, Router: dn, Lease: dn, Log: hubLog.logger()})
	domtest.SetSender(dn)
	stopDomtest := runUntilCleanup(t, ctx, domtest.Run)

	// Two refused batches and one good one, in the order the node's log holds them: a header the hub refuses at the door, then rows it
	// opens and refuses (an Endpoint the node does not serve, a field out of range), then the rows the rest of the test reads.
	pub, err := spool.PublicKey(key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := spool.NewSealer(pub)
	if err != nil {
		t.Fatal(err)
	}
	wireName := names.MustString(domain)
	row := func(ep uuid.UUID) *telemetryv1.LogRow {
		return &telemetryv1.LogRow{Ts: time.Now().Unix(), EndpointId: append([]byte(nil), ep[:]...), ProfileId: append([]byte(nil), A.Profile[:]...),
			QnameWire: append([]byte(nil), wireName.Wire()...), Qtype: 1, Action: commonv1.Action_ACTION_BLOCK,
			DecisionStage: commonv1.Stage_STAGE_FILTER, DecisionRef: []byte("filter:7"), Protocol: commonv1.Protocol_PROTOCOL_DOH,
			SourceIp: []byte{192, 0, 2, 9}, SourceCountry: "de", TrafficCat: 5}
	}
	batch := func(id uint64, rows ...*telemetryv1.LogRow) *telemetryv1.LogBatch {
		b, err := sealer.SealLogs(id, rows)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	door := batch(1, row(A.Endpoint))
	door.Count = 0
	if ack := in.Logs(ctx, node, door); ack.Durable {
		t.Fatalf("a batch with a header of no rows was taken: %+v", ack)
	}
	bad := row(A.Endpoint)
	bad.TrafficCat = 1 << 20
	for _, b := range []*telemetryv1.LogBatch{batch(2, row(uuid.New()), bad), batch(3, row(A.Endpoint), row(A.Endpoint))} {
		if ack := in.Logs(ctx, node, b); !ack.Durable {
			t.Fatalf("batch %d: %+v", b.BatchId, ack)
		}
	}
	testwait.UntilEvery(t, time.Minute, 200*time.Millisecond, "the two good rows in ClickHouse", func() bool {
		var n uint64
		return mig.QueryRow(ctx, "SELECT count() FROM ctrlz.dns_raw").Scan(&n) == nil && n == 2
	})
	// The counts of a piece's refused rows are added after its insert.
	testwait.UntilEvery(t, time.Minute, 100*time.Millisecond, "one row refused for the pair, one as invalid, one batch at the door", func() bool {
		s := in.Stats()
		return s["refused_row_pair"] == 1 && s["refused_row_invalid"] == 1 && s["log_batch_invalid"] == 1
	})

	// The api, with the real reader of the api's ClickHouse user, and one signed-in user of tenant A.
	apiStore := env.Tenant(t)
	apiConn, err := analytics.Connect(analytics.ConnConfig{Addr: addr, User: "ctrlz_api", Password: secret.New(pw["api"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = apiConn.Close() })
	adm := admission.NewAnalytics(admission.AnalyticsConfig{})
	reader, err := analytics.New(analytics.Config{Conn: apiConn, Dir: analytics.StoreDirectory{Store: apiStore}, Adm: adm})
	if err != nil {
		t.Fatal(err)
	}
	keys := authtest.APIKeys(t)
	_, invites := authtest.InviteRings(t)
	sessions := session.NewManager(apiStore, session.DefaultPolicy(), time.Now)
	if err := sessions.WithKeys(keys, keyring.DomainAuthMAC); err != nil {
		t.Fatal(err)
	}
	const panel = "panel.example.test"
	handler, err := api.New(api.Deps{
		Analytics: api.NewAnalyticsPort(reader, adm), Log: apiLog.logger(), Store: apiStore, Sessions: sessions,
		Limiter: ratelimit.New(ratelimit.Config{Service: ratelimit.Tenant, LocalOnly: true}), Keys: keys, Invites: invites,
		Hasher: authtest.FastHasher(t), PanelHost: panel, Strict: true, SpoolDir: t.TempDir(),
	}, httpx.NewHealth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"status":"ok"}`) })))
	if err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	if err := apiStore.WithTenant(ctx, A.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		iss, err := sessions.Create(tx, session.NewSession{User: A.User, Method: "password", IP: netip.MustParseAddr("203.0.113.5"), UserAgent: "t"})
		if err == nil {
			cookie = iss.Cookies()[0]
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string, limit time.Duration) (int, string) {
		rctx, rcancel := context.WithTimeout(ctx, limit)
		defer rcancel()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "/api/v1"+path, rd).WithContext(rctx)
		req.Host = panel
		req.Header.Set("X-Forwarded-For", "203.0.113.5")
		req.Header.Set("User-Agent", "name-leak-test")
		req.Header.Set("Last-Event-ID", "0.0") // only the stream reads it: from the first row
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	span := "from=" + strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10) + "&to=" + strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10)
	reads := []struct {
		what, path string
		limit      time.Duration
	}{
		{"search", "/analytics/logs?" + span + "&q=" + label, time.Minute},
		{"export", "/analytics/logs/export?" + span + "&q=" + label, time.Minute},
		// The stream ends when the request's time does; it polls every two seconds.
		{"stream", "/analytics/logs/stream?q=" + label, 7 * time.Second},
	}
	for _, r := range reads {
		if code, body := call("GET", r.path, "", r.limit); code != 200 || !strings.Contains(body, label) {
			t.Fatalf("%s: %d, and the name the test searched for is not in the answer: %.400s", r.what, code, body)
		}
	}

	// The Domain Test: asked through the api, sent by the hub, answered by the node with the name in the answer.
	code, body := call("POST", "/domain-tests", `{"endpoint_id":"`+A.Endpoint.String()+`","domain":"`+domain+`","qtype":"A"}`, time.Minute)
	var made struct {
		ID    uuid.UUID `json:"id"`
		JobID uuid.UUID `json:"job_id"`
	}
	if code != 202 || json.Unmarshal([]byte(body), &made) != nil || made.ID == uuid.Nil {
		t.Fatalf("domain test: %d %.300s", code, body)
	}
	sent := testwait.Receive(t, dn.sent, 30*time.Second, "the hub to send the Domain Test").GetDomainTest()
	answer := func(testID []byte) {
		domtest.Offer(node, &hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: &hubv1.DomainTestResult{
			TestId: testID, Answers: []*hubv1.DomainTestAnswer{{Type: "CNAME", Ttl: 60, Data: domain + "."}},
			Action: commonv1.Action_ACTION_BLOCK, Stage: commonv1.Stage_STAGE_FILTER, DecisionRef: "filter:7",
		}}})
	}
	unasked := uuid.New()
	answer(unasked[:]) // a result nobody asked for is dropped with the name in it
	answer(sent.GetTestId())
	testwait.UntilEvery(t, 30*time.Second, 200*time.Millisecond, "the Domain Test to be done", func() bool {
		code, body := call("GET", "/domain-tests/"+made.ID.String(), "", time.Minute)
		return code == 200 && strings.Contains(body, `"done"`) && strings.Contains(body, label)
	})

	// The preview: asked through the api, run by the worker's River job over the rows of the log.
	var fw, mw int32
	if err := env.DB.Scan(ctx, `SELECT f.wire_id, m.wire_id FROM ctrlz.catalog_filter f JOIN ctrlz.catalog_filter_mode m ON m.filter_id = f.id
WHERE f.id = 'ads-trackers' AND m.mode = 'strict'`, nil, &fw, &mw); err != nil {
		t.Fatal(err)
	}
	workerStore := env.Worker(t)
	prevConn, err := analytics.Connect(analytics.ConnConfig{Addr: addr, User: "ctrlz_preview", Password: secret.New(pw["preview"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prevConn.Close() })
	prevReader, err := analytics.New(analytics.Config{Conn: prevConn, Dir: analytics.StoreDirectory{Store: workerStore}, Adm: admission.NewAnalytics(admission.AnalyticsConfig{})})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := preview.New(preview.Config{Store: workerStore, Reader: preview.Adapter{R: prevReader},
		Catalog: canaryCatalog{strict: policy.FilterWire(uint16(fw), uint16(mw)), name: domain}, Log: workerLog.logger()})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := batchjobs.New(batchjobs.Config{Store: workerStore, Env: &profiles.Env{Catalog: locations.Store{}}, Log: workerLog.logger(),
		Preview: runner, Poll: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	stopWorker := runUntilCleanup(t, ctx, func(ctx context.Context) { _ = jobs.Run(ctx) })
	previewPath := "/profiles/" + A.Profile.String() + "/filters/ads-trackers/preview"
	askPreview := func(want string) string {
		code, body := call("POST", previewPath, `{"target_mode":"off","window_days":1}`, time.Minute)
		if code != 202 || json.Unmarshal([]byte(body), &made) != nil || made.JobID == uuid.Nil {
			t.Fatalf("preview: %d %.300s", code, body)
		}
		testwait.UntilEvery(t, 90*time.Second, 500*time.Millisecond, "the preview to end "+want, func() bool {
			code, got := call("GET", previewPath+"/"+made.JobID.String(), "", time.Minute)
			body = got
			return code == 200 && (strings.Contains(got, `"status":"done"`) || strings.Contains(got, `"status":"failed"`))
		})
		if !strings.Contains(body, `"status":"`+want+`"`) {
			t.Fatalf("the preview did not end %s: %.600s", want, body)
		}
		return body
	}
	if got := askPreview("done"); !strings.Contains(got, label) {
		t.Fatalf("the preview's result does not name the canary, so the name did not go through the worker: %.600s", got)
	}

	// The raw table goes away under all three: ClickHouse's error for a query on a table that is not there can repeat the query, with
	// the searched name in it, so every service meets an error while it holds the name.
	if err := mig.Exec(ctx, "RENAME TABLE ctrlz.dns_raw TO ctrlz.dns_raw_gone"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	for _, r := range reads {
		if code, body := call("GET", r.path, "", r.limit); code != 503 {
			t.Errorf("%s with the table gone: %d %.300s, want 503", r.what, code, body)
		}
	}
	askPreview("failed")
	if ack := in.Logs(ctx, node, batch(4, row(A.Endpoint))); !ack.Durable {
		t.Fatalf("batch 4: %+v", ack)
	}
	testwait.UntilEvery(t, time.Minute, 100*time.Millisecond, "the hub to log its failed insert", func() bool {
		return strings.Contains(hubLog.String(), "a ClickHouse call failed")
	})

	// Every loop stops before anything is judged, so nothing is written after it is read.
	stopWorker()
	stopDomtest()
	stopHub()
	if !strings.Contains(workerLog.String(), "preview ended") {
		t.Fatalf("the worker's log is not captured: %q", workerLog.String())
	}

	places := map[string]string{"the api's log": apiLog.String(), "the hub's log": hubLog.String(), "the worker's log": workerLog.String()}
	alertMu.Lock()
	places["the hub's alerts"] = alerts.String()
	alertMu.Unlock()
	chLogs, err := deploy.Docker(ctx, "logs", chName).CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs of ClickHouse: %v", err)
	}
	places["the ClickHouse container's log"] = string(chLogs)
	chFiles, err := deploy.Docker(ctx, "exec", chName, "sh", "-c", "cat /var/log/clickhouse-server/* 2>/dev/null || true").CombinedOutput()
	if err != nil {
		t.Fatalf("the ClickHouse log directory: %v", err)
	}
	places["the ClickHouse log files"] = string(chFiles)
	if places["the Postgres container's log"], err = cluster.Logs(ctx); err != nil {
		t.Fatalf("the Postgres log: %v", err)
	}
	for what, text := range places {
		if f := findName(text, label); f != "" {
			i := max(strings.Index(strings.ToLower(text), strings.ToLower(f)), 0)
			t.Errorf("%s holds a user's domain (%q): %.400s", what, f, text[max(i-200, 0):])
		}
	}

	// Every table of every schema: the audit table, the River jobs, the outbox, the alerts and whatever a later change adds.
	super, err := env.DB.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()
	rows, err := super.Query(ctx, `SELECT format('%I.%I', schemaname, tablename) FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// A row is searched for every form a log is searched for: a JSON column (River args, the outbox, an audit detail) holds a name that
	// went through a Go []byte as base64, which neither the text nor the hex shows.
	forms := nameForms(label)
	const holdsName = "(EXISTS (SELECT 1 FROM unnest($1::text[]) AS f WHERE strpos(lower(canary_row::text), lower(f)) > 0) OR " +
		"EXISTS (SELECT 1 FROM unnest($2::text[]) AS f WHERE strpos(canary_row::text, f) > 0))"
	// The condition is shown each form first: one that matches nothing would pass every table but the two that must hold the name.
	for what, v := range map[string]any{
		"the text in upper case": strings.ToUpper(label), "hex in upper case": strings.ToUpper(hex.EncodeToString([]byte(label))),
		"a %v list": fmt.Sprint([]byte(label)), "JSON bytes": []byte(label), "JSON bytes one byte off": append([]byte{1}, label+".x"...),
		"JSON bytes two bytes off": append([]byte{1, 2}, label+".x"...),
	} {
		held, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := super.QueryRow(ctx, "SELECT count(*) FROM (SELECT $3::text AS held) AS canary_row WHERE "+holdsName,
			forms[:2], forms[2:], string(held)).Scan(&n); err != nil || n != 1 {
			t.Fatalf("the search of the tables does not see %s: %d, %v", what, n, err)
		}
	}
	// The two places the spec keeps a user's domain for the user: the Domain Test (10.2) and the preview's result (9.3).
	allowed := map[string]bool{"ctrlz.domain_tests": false, "ctrlz.filter_preview_results": false}
	seen := map[string]bool{}
	for _, table := range tables {
		seen[table] = true
		var n int
		if err := super.QueryRow(ctx, "SELECT count(*) FROM "+table+" AS canary_row WHERE "+holdsName, forms[:2], forms[2:]).Scan(&n); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if n == 0 {
			continue
		}
		if _, ok := allowed[table]; !ok {
			t.Errorf("%s holds a user's domain in %d rows", table, n)
			continue
		}
		allowed[table] = true
	}
	for table, held := range allowed {
		if !held {
			t.Errorf("%s does not hold the canary: the search of the tables proves nothing about the rest", table)
		}
	}
	var riverJobs int
	if err := super.QueryRow(ctx, "SELECT count(*) FROM river.river_job").Scan(&riverJobs); err != nil || riverJobs == 0 {
		t.Errorf("the previews left no River row (%d, %v), so the search of River proves nothing", riverJobs, err)
	}
	for _, must := range []string{"ctrlz.audit_log", "river.river_job", "ctrlz.alerts", "ctrlz.job_outbox"} {
		if !seen[must] {
			t.Errorf("%s was not among the %d tables searched", must, len(tables))
		}
	}
}
