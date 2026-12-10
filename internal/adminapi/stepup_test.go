package adminapi

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The tests of p1-auth 3.5a for the admin API (D88, second half). Every browser of these tests sets noStepUp: the proof is made the
// way an admin makes it, with a code, and nothing makes it by the back door.

// stepRoutes are the seven routes of D88's admin list with a request each that reaches the handler: the route either answers its
// success or its own refusal, and in both cases the proof has been spent by then.
func stepRoutes(t *testing.T, r *rig, b *browser) []struct {
	method, path string
	body         any
	reached      func(*aresp) bool // the handler ran: anything but the gate
	call         func(b *browser, tok string) *aresp
} {
	u := r.newOTUser(t, b)
	gateless := func(res *aresp) bool { return res.Code != 403 && res.Code != 401 }
	type route = struct {
		method, path string
		body         any
		reached      func(*aresp) bool
		call         func(b *browser, tok string) *aresp
	}
	hdr := func(tok string) map[string]string { return map[string]string{stepUpHeader: tok} }
	id := uuid.NewString()
	return []route{
		{"POST", "/tenants/" + u.Tenant.String() + "/users/" + u.User.String() + "/one-time-password", map[string]any{}, func(res *aresp) bool { return res.Code == 200 },
			func(b *browser, tok string) *aresp {
				return b.call("POST", "/tenants/"+u.Tenant.String()+"/users/"+u.User.String()+"/one-time-password", map[string]any{}, hdr(tok))
			}},
		{"PUT", "/settings/webauthn", map[string]any{"rp_id": "test", "enabled": false}, func(res *aresp) bool { return res.Code == 422 },
			func(b *browser, tok string) *aresp {
				return b.call("PUT", "/settings/webauthn", map[string]any{"rp_id": "test", "enabled": false}, hdr(tok))
			}},
		{"POST", "/nodes/" + id + ":approve", nil, func(res *aresp) bool { return res.Code == 404 },
			func(b *browser, tok string) *aresp { return b.call("POST", "/nodes/"+id+":approve", nil, hdr(tok)) }},
		{"POST", "/nodes/" + id + ":revoke", nil, func(res *aresp) bool { return res.Code == 404 },
			func(b *browser, tok string) *aresp { return b.call("POST", "/nodes/"+id+":revoke", nil, hdr(tok)) }},
		{"PUT", "/settings/domain", map[string]any{"dns_zone": "example.ir"}, func(res *aresp) bool { return res.Code == 422 },
			func(b *browser, tok string) *aresp {
				return b.call("PUT", "/settings/domain", map[string]any{"dns_zone": "example.ir"}, hdr(tok))
			}},
		{"POST", "/certificates", map[string]any{"kind": "panel", "chain_pem": "-----BEGIN CERTIFICATE-----" + strings.Repeat("A", 60), "key_pem": "-----BEGIN PRIV" + "ATE KEY-----" + strings.Repeat("A", 60)}, gateless,
			func(b *browser, tok string) *aresp {
				return b.call("POST", "/certificates", map[string]any{"kind": "panel", "chain_pem": "-----BEGIN CERTIFICATE-----" + strings.Repeat("A", 60), "key_pem": "-----BEGIN PRIV" + "ATE KEY-----" + strings.Repeat("A", 60)}, hdr(tok))
			}},
		{"POST", fmt.Sprintf("/xray-configs/%s:reveal", id), nil, func(res *aresp) bool { return res.Code == 404 },
			func(b *browser, tok string) *aresp {
				return b.call("POST", fmt.Sprintf("/xray-configs/%s:reveal", id), nil, hdr(tok))
			}},
	}
}

// TestEachTimeAdminRoutesAskForAProofInsideTheWindow: the login opened the fresh window, and none of the seven routes reads it. With no
// header each is 403 step_up_required; a token made with a code for it serves it once and the same token again is refused; and the
// call that made the token left the window and the check stamp as they were.
func TestEachTimeAdminRoutesAskForAProofInsideTheWindow(t *testing.T) {
	r := newIntakeRig(t)
	b, seed := r.admin(t)
	b.noStepUp = true
	id := uuid.NewString()
	u := r.newOTUser(t, b)
	reissue := "/tenants/" + u.Tenant.String() + "/users/" + u.User.String() + "/one-time-password"

	// No header, inside the window.
	b.post(reissue, map[string]any{}).want(403, "step_up_required")
	b.put("/settings/webauthn", map[string]any{"rp_id": "test", "enabled": false}).want(403, "step_up_required")
	b.post("/nodes/"+id+":approve", nil).want(403, "step_up_required")
	b.post("/nodes/"+id+":revoke", nil).want(403, "step_up_required")
	b.put("/settings/domain", map[string]any{"dns_zone": "example.ir"}).want(403, "step_up_required")
	b.post("/certificates", map[string]any{"kind": "panel", "chain_pem": "-----BEGIN CERTIFICATE-----" + strings.Repeat("A", 60), "key_pem": "-----BEGIN PRIV" + "ATE KEY-----" + strings.Repeat("A", 60)}).want(403, "step_up_required")
	b.post(fmt.Sprintf("/xray-configs/%s:reveal", id), nil).want(403, "step_up_required")
	// Another route of the same window is served as it was.
	b.get("/settings/domain").want(200, "")

	stamp := func() string {
		var at string
		r.env.Scan(t, `SELECT totp_verified_at::text FROM ctrlz.admin_sessions WHERE revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`, nil, &at)
		return at
	}
	for _, rt := range stepRoutes(t, r.rig, b) {
		before := stamp()
		r.freeStep(t)
		tok := b.mustStepUp(t, totpNow(seed), rt.method, strings.SplitN(rt.path, "?", 2)[0])
		if stamp() != before {
			t.Fatalf("%s %s: a proof moved the check stamp", rt.method, rt.path)
		}
		res := rt.call(b, tok)
		if !rt.reached(res) {
			t.Fatalf("%s %s with a proof: %d %s", rt.method, rt.path, res.Code, res.Body)
		}
		rt.call(b, tok).want(403, "step_up_required")
	}
}

// TestAnAdminProofNeverOpensTheWindow: a token moves neither the window nor the check stamp.
func TestAnAdminProofNeverOpensTheWindow(t *testing.T) {
	r := newRig(t)
	b, seed := r.admin(t)
	b.noStepUp = true
	r.ageFresh(t, 3*time.Hour)
	b.post("/users", map[string]any{"phone": "09125550201"}).want(403, "totp_fresh_required")

	r.freeStep(t)
	tok := b.mustStepUp(t, totpNow(seed), "PUT", "/settings/webauthn")
	// The window is still closed to a route that reads it.
	b.post("/users", map[string]any{"phone": "09125550201"}).want(403, "totp_fresh_required")
	// And the token still serves the route it was made for.
	res := b.call("PUT", "/settings/webauthn", map[string]any{"rp_id": "test", "enabled": false}, map[string]string{stepUpHeader: tok})
	res.want(422, "validation_failed")
}

// TestAnAdminProofIsBoundToItsSessionAndRequest: another session of the admin, and another request, are refused.
func TestAnAdminProofIsBoundToItsSessionAndRequest(t *testing.T) {
	r := newRig(t)
	b, seed := r.admin(t)
	b.noStepUp = true
	other := r.browser()
	other.noStepUp = true
	r.freeStep(t)
	other.mustLogin(seed)

	x, y := uuid.NewString(), uuid.NewString()
	r.freeStep(t)
	tok := b.mustStepUp(t, totpNow(seed), "POST", "/nodes/"+x+":approve")
	hdr := map[string]string{stepUpHeader: tok}
	// Another session of the same admin.
	other.call("POST", "/nodes/"+x+":approve", nil, hdr).want(403, "step_up_required")
	// Another node, and the other route on the same node.
	b.call("POST", "/nodes/"+y+":approve", nil, hdr).want(403, "step_up_required")
	b.call("POST", "/nodes/"+x+":revoke", nil, hdr).want(403, "step_up_required")
	// None of those spent it.
	b.call("POST", "/nodes/"+x+":approve", nil, hdr).want(404, "not_found")
}

// TestAnAdminProofCodeIsSpent: the code that made a token is a spent step, so one code does not make two tokens, and a code a login
// used cannot make one; a wrong code counts as it does for the window.
func TestAnAdminProofCodeIsSpent(t *testing.T) {
	r := newRig(t)
	seed := r.setupAdmin(t, true)
	b := r.browser()
	b.noStepUp = true
	r.freeStep(t)
	code := totpNow(seed)
	b.login(adminPW, code).want(200, "")
	for_ := map[string]any{"method": "POST", "path": "/certificates"}
	// The code of the login is spent.
	b.post("/auth/totp/fresh", map[string]any{"code": code, "for": for_}).want(401, "totp_step_reused")

	// A code the step is free for makes one token, and the same code makes no second one.
	r.freeStep(t)
	once := totpNow(seed)
	b.post("/auth/totp/fresh", map[string]any{"code": once, "for": for_}).want(201, "")
	b.post("/auth/totp/fresh", map[string]any{"code": once, "for": for_}).want(401, "totp_step_reused")
	b.post("/auth/totp/fresh", map[string]any{"code": "000000", "for": for_}).want(401, "totp_invalid")
}

// TestAnAdminProofForATargetOffTheListIsRefused: the request named in `for` is judged before the code is looked at.
func TestAnAdminProofForATargetOffTheListIsRefused(t *testing.T) {
	r := newRig(t)
	b, seed := r.admin(t)
	b.noStepUp = true
	r.freeStep(t)
	code := totpNow(seed)
	for name, target := range map[string]map[string]any{
		"a read":              {"method": "POST", "path": "/me"},
		"a route of the list": {"method": "POST", "path": "/users"},
		"a tenant route":      {"method": "DELETE", "path": "/account/passkeys/" + uuid.NewString()},
		"a window route":      {"method": "PUT", "path": "/settings/registration"},
	} {
		res := b.post("/auth/totp/fresh", map[string]any{"code": code, "for": target})
		if res.Code != 422 || res.errCode() != "validation_failed" {
			t.Errorf("%s: %d %s", name, res.Code, res.Body)
		}
	}
	// None of them spent the code: it still makes a token.
	b.post("/auth/totp/fresh", map[string]any{"code": code, "for": map[string]any{"method": "POST", "path": "/certificates"}}).want(201, "")
	if r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'admin.totp_fresh' AND params ->> 'for' = 'uploadCertificate'`) != 1 {
		t.Error("the audit row of a proof does not name the operation")
	}
}
