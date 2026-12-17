package adminapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// opsRig serves the generated strict handler of the P6 operations routes over a fake store, with the admin principal planted by a middleware.
// The pipeline (origin, step-up, body checks) is not in it: those are tested with the pipeline, and what is tested here is what each route
// decides. A route reached through the real router means the path, the method and the parameter parsing are the document's.
type opsRig struct {
	t     *testing.T
	f     *fakeOps
	s     *Server
	h     http.Handler
	admin uuid.UUID
	now   time.Time
	inbox string
}

type opsEnvelope struct {
	Code   string             `json:"code"`
	Fields []httpx.FieldError `json:"fields,omitempty"`
}

func newOpsRig(t *testing.T) *opsRig {
	t.Helper()
	r := &opsRig{t: t, f: newFakeOps(), admin: uuid.New(), now: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC), inbox: t.TempDir()}
	root, err := os.OpenRoot(r.inbox)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	r.s = &Server{d: Deps{opsStore: r.f, clock: func() time.Time { return r.now }, PanelHost: "panel.example.test", AdminHost: "admin.example.test"}, inbox: root}
	r.h = r.router(r.admin)
	return r
}

// router builds the chi router of the strict server for one admin.
func (r *opsRig) router(admin uuid.UUID) http.Handler {
	strict := gen.NewStrictHandlerWithOptions(r.s, nil, gen.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, _ error) { writeOpsErr(w, httpx.BadRequest()) },
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			var he *httpx.Error
			if errors.As(err, &he) {
				writeOpsErr(w, he)
				return
			}
			writeOpsErr(w, httpx.New(http.StatusInternalServerError, "internal"))
		},
	})
	mux := chi.NewRouter()
	gen.HandlerWithOptions(strict, gen.ChiServerOptions{BaseURL: "/v1", BaseRouter: mux, Middlewares: []gen.MiddlewareFunc{func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			ctx := session.WithAdmin(q.Context(), session.AdminPrincipal{AdminID: admin, SessionID: uuid.New()})
			next.ServeHTTP(w, q.WithContext(ctx))
		})
	}}})
	return mux
}

func writeOpsErr(w http.ResponseWriter, e *httpx.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(opsEnvelope{Code: e.Code, Fields: e.Fields})
}

type opsResp struct {
	t    *testing.T
	code int
	body []byte
}

func (r *opsRig) do(method, path string, body any) *opsResp {
	r.t.Helper()
	return r.doAs(r.h, method, path, body, "application/json")
}

func (r *opsRig) doAs(h http.Handler, method, path string, body any, ctype string) *opsResp {
	r.t.Helper()
	var rd io.Reader
	switch v := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			r.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "/v1"+path, rd)
	req.Header.Set("Content-Type", ctype)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return &opsResp{t: r.t, code: rec.Code, body: rec.Body.Bytes()}
}

func (r *opsRig) get(path string) *opsResp            { return r.do(http.MethodGet, path, nil) }
func (r *opsRig) post(path string, body any) *opsResp { return r.do(http.MethodPost, path, body) }
func (r *opsRig) put(path string, body any) *opsResp  { return r.do(http.MethodPut, path, body) }
func (r *opsRig) delete(path string) *opsResp         { return r.do(http.MethodDelete, path, nil) }
func (r *opsRig) putRaw(path string, body []byte) *opsResp {
	return r.doAs(r.h, http.MethodPut, path, body, "application/octet-stream")
}

// want asserts the status and, when code is not empty, the error code of the answer.
func (a *opsResp) want(status int, code string) *opsResp {
	a.t.Helper()
	if a.code != status {
		a.t.Fatalf("status = %d, want %d (body %.200s)", a.code, status, a.body)
	}
	if code != "" {
		var e opsEnvelope
		_ = json.Unmarshal(a.body, &e)
		if e.Code != code {
			a.t.Fatalf("code = %q, want %q", e.Code, code)
		}
	}
	return a
}

func (a *opsResp) into(v any) {
	a.t.Helper()
	if err := json.Unmarshal(a.body, v); err != nil {
		a.t.Fatalf("answer does not decode: %v (%.200s)", err, a.body)
	}
}

func (r *opsRig) inboxFiles() []string {
	es, err := os.ReadDir(r.inbox)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, filepath.Base(e.Name()))
	}
	return out
}

func (r *opsRig) auditActions() []string {
	var out []string
	for _, a := range r.f.audits {
		out = append(out, a.Action)
	}
	return out
}
