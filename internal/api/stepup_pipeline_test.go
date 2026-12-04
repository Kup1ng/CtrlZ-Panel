package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// eachSpender stands in for the store: it counts what the pipeline asks it, and answers as told.
type eachSpender struct {
	mu      sync.Mutex
	targets []string
	tokens  []string
	ok      bool
	err     error
}

func (s *eachSpender) Spend(_ context.Context, target, tok string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets = append(s.targets, target)
	s.tokens = append(s.tokens, tok)
	return s.ok, s.err
}

func (s *eachSpender) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.targets)
}

const eachDoc = `paths:
  /t/each/{id}:
    post: {operationId: each, x-ctrlz-auth: reauth, x-ctrlz-step-up: each, x-ctrlz-rate: sensitive}
`

// TestBuildRefusesAMarkedDocumentWithoutAProofSpender: a marked route cannot go live with nothing to ask for the proof.
func TestBuildRefusesAMarkedDocumentWithoutAProofSpender(t *testing.T) {
	r := newRig(t, true)
	ops, err := apispec.Parse([]byte(eachDoc), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	pl := &httpx.Pipeline{
		Log: slog.New(slog.DiscardHandler), Strict: true, Limiter: r.lim, Service: ratelimit.Tenant, Ops: ops, SkipRequestCheck: true,
		Resolver: resolver{m: r.m}, BaseURL: "/api/v1", Host: httpx.StaticHost(host),
	}
	if _, err := pl.Build(); err == nil {
		t.Fatal("a pipeline with a marked operation and no spender was built")
	}
	pl.StepUps = &eachSpender{}
	if _, err := pl.Build(); err != nil {
		t.Fatal(err)
	}
}

// TestTheProofStepRunsBeforeTheHandlerAndOnlyWithAHeader: no header is a refusal that costs no spend; a token the spender refuses
// stops the request before the handler; a fault of the spender is a 503 that does not run the handler either; and a token it accepts
// lets the handler run once, with the target the route and the request spell.
func TestTheProofStepRunsBeforeTheHandlerAndOnlyWithAHeader(t *testing.T) {
	r := newRig(t, true)
	sp := &eachSpender{}
	ops, err := apispec.Parse([]byte(eachDoc), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	pl := &httpx.Pipeline{
		Log: slog.New(slog.DiscardHandler), Strict: true, Limiter: r.lim, Service: ratelimit.Tenant, Ops: ops, SkipRequestCheck: true,
		Resolver: resolver{m: r.m}, BaseURL: "/api/v1", Host: httpx.StaticHost(host), StepUps: sp,
	}
	built, err := pl.Build()
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	built.Router.With(built.PerOp).Post("/v1/t/each/{id}", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ran++
		fmt.Fprint(w, `{}`)
	}))
	root := chi.NewRouter()
	root.Mount("/api", built.Router)

	// A session with NO window: the gate is the class below (session), so only the proof is missing.
	s := r.login(t, r.env.A.Tenant, r.env.A.User, false, false)
	send := func(tok string) int {
		h := map[string]string{}
		if tok != "" {
			h[httpx.StepUpHeader] = tok
		}
		w := r.do(t, root, call{method: "POST", path: "/api/v1/t/each/abc-1", cookies: [](*http.Cookie){sessionCk(s)}, hdr: h})
		if w.Code == 403 {
			if got := errCode(t, w); got != "step_up_required" {
				t.Fatalf("403 %s", got)
			}
		}
		return w.Code
	}

	if got := send(""); got != 403 || sp.calls() != 0 || ran != 0 {
		t.Fatalf("no header: %d, %d spends, %d runs; want 403, none, none", got, sp.calls(), ran)
	}
	if got := send("x"); got != 403 || sp.calls() != 1 || ran != 0 {
		t.Fatalf("a refused token: %d, %d spends, %d runs", got, sp.calls(), ran)
	}
	sp.err = fmt.Errorf("store: %w", context.DeadlineExceeded)
	if got := send("x"); got != 503 || ran != 0 {
		t.Fatalf("a fault of the spender: %d, %d runs, want 503 and none", got, ran)
	}
	sp.err, sp.ok = nil, true
	if got := send("x"); got != 200 || ran != 1 {
		t.Fatalf("an accepted token: %d, %d runs", got, ran)
	}
	if want := "POST /t/each/abc-1"; sp.targets[len(sp.targets)-1] != want {
		t.Fatalf("the target the pipeline spent is %q, want %q", sp.targets[len(sp.targets)-1], want)
	}
}
