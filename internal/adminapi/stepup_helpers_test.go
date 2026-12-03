package adminapi

import (
	"strings"
	"sync"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/token"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const stepUpHeader = "X-Ctrlz-Step-Up"

var markedOps = sync.OnceValues(func() ([]apispec.Operation, error) {
	return apispec.Parse(api.Admin(), ratelimit.Admin)
})

// autoStepUp is the test browser's stand-in for the dialog (p1-auth 3.5a). The flow tests of the seven admin routes on D88's every-time
// list were written when the fresh window served them, and what they test is the route. So for a request that names one of those routes,
// from a live ready session, the browser writes the token straight into the session's slot and sends it. The proof itself (a code asked
// for, spent once, bound to a request and a session) is tested by the tests of 3.5a, which set noStepUp and make the token the way an
// admin does.
func (b *browser) autoStepUp(method, path string) string {
	if b.noStepUp {
		return ""
	}
	ops, err := markedOps()
	if err != nil {
		b.tb().Fatal(err)
	}
	p, _, _ := strings.Cut(path, "?")
	op, ok := apispec.MatchTarget(ops, method, p)
	if !ok {
		return ""
	}
	ck := b.jar[session.CookieAdmin]
	if ck == nil {
		return ""
	}
	info, found, err := b.r.m.AdminLookup(b.r.env.Ctx, ck.Value)
	if err != nil || !found || b.r.m.AdminCheck(info, apispec.Admin) != nil {
		return ""
	}
	var tok string
	err = b.r.adm.WithGlobal(b.r.env.Ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		t, _, err := b.r.m.AdminStepUp(g, info.SessionID, token.HashString(ck.Value), op.Method+" "+p)
		tok = t.Reveal()
		return err
	})
	if err != nil {
		b.tb().Fatalf("the test browser could not make a step-up token: %v", err)
	}
	return tok
}

// mustStepUp makes a token for one request the way an admin does: POST /auth/totp/fresh with a code and `for`.
func (b *browser) mustStepUp(t *testing.T, code, method, path string) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	b.post("/auth/totp/fresh", map[string]any{"code": code, "for": map[string]any{"method": method, "path": path}}).want(201, "").json(&out)
	if out.Token == "" {
		t.Fatal("a step-up proof returned no token")
	}
	return out.Token
}
