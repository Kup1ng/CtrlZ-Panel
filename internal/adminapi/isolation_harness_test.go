package adminapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
)

// admIso is the fixture of rule isolation-success-coverage for the admin API. The admin acts on
// the console and, through three routes, on tenants: POST /users makes one, the re-issue of a
// one-time password changes one user. Every other route writes rows no tenant owns, so the case
// for it is that it SUCCEEDS, leaves both tenants' digests as they were, and the write it claims
// is there. A route that quietly touched a tenant would move a digest, and a call that was
// refused would fail on its status: either way the label cannot hide it.
type admIso struct {
	r    *rig
	db   *isolation.Tenants
	b    *browser // the admin signed in by the last Arrange
	seed secret.Bytes
	base int // the count Arrange took, for Proof
	id   string
	body map[string]any
}

func (e *admIso) t() *testing.T { return e.r.t }

// prepare puts the console account in a known state and clears what a login would trip on.
func (e *admIso) prepare(ready bool) secret.Bytes {
	t := e.t()
	e.r.env.Exec(t, `DELETE FROM ctrlz.admin_sessions; DELETE FROM ctrlz.auth_throttle;`)
	return e.r.setupAdmin(t, ready)
}

// login signs the ready admin in; the login opens the fresh window, so the admin-fresh routes work.
func (e *admIso) login() {
	e.seed = e.prepare(true)
	e.b = e.r.browser()
	e.b.mustLogin(e.seed)
}

func (e *admIso) count(sql string) int { return e.r.count(e.t(), sql) }

func aresult(r *aresp) isolation.Result {
	return isolation.Result{Status: r.Code, Body: r.Body, Cookies: strings.Join(r.H.Values("Set-Cookie"), "; ")}
}

const (
	auditRows = `SELECT count(*) FROM ctrlz.audit_log`
)

// elsewhere builds the fixture of a write that no tenant owns. arrange runs once, for B (the
// console has one admin, not two), and countSQL is read after it and after the call: the number
// must have grown, or be exactly want when want is given.
func (e *admIso) elsewhere(status int, reason, countSQL string, arrange func(), call func() *aresp) isolation.Fixture {
	return isolation.Fixture{
		Effect: isolation.Elsewhere, Status: status, Reason: reason,
		Arrange: func(w isolation.Who) {
			if w == isolation.B {
				arrange()
				e.base = e.count(countSQL)
			}
		},
		Call: func() isolation.Result { return aresult(call()) },
		Proof: func() error {
			if n := e.count(countSQL); n <= e.base {
				return fmt.Errorf("%s: %d before the call, %d after", countSQL, e.base, n)
			}
			return nil
		},
	}
}

// reads is the fixture of a GET.
func (e *admIso) reads(arrange func(), path string, sees func() []string) isolation.Fixture {
	return isolation.Fixture{
		Effect: isolation.Shows, Status: 200, Sees: sees,
		Arrange: func(w isolation.Who) {
			if w == isolation.B {
				arrange()
			}
		},
		Call: func() isolation.Result { return aresult(e.b.get(strings.ReplaceAll(path, "{id}", e.id))) },
	}
}

// of is the seeded tenant of a side.
func (e *admIso) of(w isolation.Who) catalogtest.SeedIDs {
	if w == isolation.B {
		return e.r.env.B
	}
	return e.r.env.A
}

// act is the body of an act that takes a reason and a note and nothing else.
func (e *admIso) act() map[string]any {
	return map[string]any{"reason": "test", "note": "iso"}
}

// changes is the fixture of an act that writes rows B owns: arrange runs for A and then for B, and the call is B's.
func (e *admIso) changes(status int, arrange func(w isolation.Who), call func() *aresp) isolation.Fixture {
	return isolation.Fixture{
		Effect: isolation.Changes, Status: status,
		Arrange: arrange,
		Call:    func() isolation.Result { return aresult(call()) },
	}
}

func (e *admIso) fixtures() map[string]isolation.Fixture {
	r := e.r
	t := r.t
	login := func() { e.login() }
	const console = "writes console state that no tenant owns"
	// gateways gives both SMS providers credentials, the state routing and templates need.
	gateways := func() {
		e.login()
		// An earlier case (putSmsGateway) leaves its credentials pending, and a PUT refuses while a pair waits
		// (db-r19-2): the console frees the gateway, as `sms discard` does.
		r.env.Exec(t, `UPDATE ctrlz.sms_gateways SET credentials_pending_ct = NULL, pending_hint = NULL`)
		e.b.put("/sms/gateways/sms_ir", map[string]any{"credentials": map[string]string{"api_key": "key-sms-ir-123456"}, "cost_per_message": "120.5"}).want(200, "")
		e.b.put("/sms/gateways/melipayamak", map[string]any{"credentials": map[string]string{"username": "userABCD", "password": "hunter2-secret"}}).want(200, "")
		// What routing and a test send need is ACTIVE credentials, which only the console makes (admin-r18-1).
		confirmAtConsole(t, r, "sms_ir")
		confirmAtConsole(t, r, "melipayamak")
	}
	tenantB := func() string { return r.env.B.Tenant.String() }

	// The catalogue is global: no tenant owns a row of it, so each write is Elsewhere and each read is a read of the shared content. The seeds are
	// idempotent (each arrange clears what an earlier fixture left), and the proof is the audit row a write must leave.
	catClear := func() {
		e.login()
		r.env.Exec(t, `DELETE FROM ctrlz.catalog_requests; DELETE FROM ctrlz.catalog_overrides; DELETE FROM ctrlz.catalog_revisions;`)
	}
	catSource := `INSERT INTO ctrlz.catalog_sources (id, class) VALUES ('hagezi/light', 'filters') ON CONFLICT (id) DO UPDATE SET enabled = true`
	catService := `INSERT INTO ctrlz.catalog_service (slug, wire_id, category_id, name_en, name_fa) VALUES ('iso-svc', 61001, 'video', 'Iso', 'ایزو') ON CONFLICT (slug) DO NOTHING`
	catRevision := func(state string) func() {
		return func() {
			catClear()
			r.env.Exec(t, catSource)
			r.env.Scan(t, `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state) VALUES ('hagezi/light', decode(repeat('ab', 32), 'hex'), 'online', '`+state+`') RETURNING id::text`, nil, &e.id)
		}
	}
	catVersions := func() {
		catClear()
		r.env.Exec(t, `UPDATE ctrlz.catalog_versions SET state = 'retired' WHERE state = 'previous' AND version <> 990001`)
		r.env.Exec(t, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (990001, decode(repeat('04', 16), 'hex'), 'previous') ON CONFLICT (version) DO UPDATE SET state = 'previous'`)
	}
	// A restore is taken only when it can put something back (p6-catalog 6.5): an enabled source that differs between the previous and the current
	// version, and the revision the previous one used still kept.
	catRestorable := func() {
		catVersions()
		r.env.Exec(t, catSource)
		r.env.Exec(t, `INSERT INTO ctrlz.catalog_revisions (source_id, sha256, origin, state) VALUES ('hagezi/light', decode(repeat('ab', 32), 'hex'), 'online', 'previous')`)
		r.env.Exec(t, `INSERT INTO ctrlz.catalog_versions (version, key, state) SELECT 990002, decode(repeat('05', 16), 'hex'), 'current' WHERE NOT EXISTS (SELECT 1 FROM ctrlz.catalog_versions WHERE state = 'current') ON CONFLICT (version) DO UPDATE SET state = 'current'`)
		r.env.Exec(t, `UPDATE ctrlz.catalog_versions SET inputs = jsonb_build_object('sources', jsonb_build_object('hagezi/light', repeat('ab', 32))) WHERE version = 990001`)
		r.env.Exec(t, `UPDATE ctrlz.catalog_versions SET inputs = jsonb_build_object('sources', jsonb_build_object('hagezi/light', repeat('cd', 32))) WHERE state = 'current'`)
	}
	audited := func(action string) string {
		return `SELECT count(*) FROM ctrlz.audit_log WHERE action = '` + action + `'`
	}
	post := func(path string, body any) func() *aresp { return func() *aresp { return e.b.post(path, body) } }

	return map[string]isolation.Fixture{
		"adminLogin": e.elsewhere(200, "opens a console session, which no tenant owns", `SELECT count(*) FROM ctrlz.admin_sessions`,
			func() { e.seed = e.prepare(true); e.b = r.browser(); r.freeStep(t) },
			func() *aresp { return e.b.login(adminPW, totpNow(e.seed)) }),
		"adminLogout": e.elsewhere(204, "ends a console session", `SELECT count(*) FROM ctrlz.admin_sessions WHERE revoked_at IS NOT NULL`, login,
			func() *aresp { return e.b.post("/auth/logout", nil) }),
		"adminTotpFresh": e.elsewhere(200, "opens the fresh window of a console session", `SELECT count(*) FROM ctrlz.admin_sessions WHERE totp_verified_at > now() - interval '1 minute'`,
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.admin_sessions SET totp_verified_at = now() - interval '3 hours'`)
				r.freeStep(t)
			},
			func() *aresp { return e.b.post("/auth/totp/fresh", map[string]any{"code": totpNow(e.seed)}) }),
		"getAdminMe": e.reads(login, "/me", func() []string { return []string{adminName} }),
		"ackAdminNotices": func() isolation.Fixture {
			f := e.elsewhere(204, "dismisses a banner of the console account", `SELECT count(*) FROM ctrlz.admin_users WHERE pending_notice IS NULL`,
				func() {
					e.seed = e.prepare(true)
					r.env.Exec(t, `UPDATE ctrlz.admin_users SET pending_notice = '[{"kind":"password_reset","at":"2020-01-01T00:00:00Z"}]'::jsonb`)
					e.b = r.browser()
					e.b.mustLogin(e.seed)
				},
				func() *aresp { return e.b.post("/me/notices/ack", map[string]any{}) })
			return f
		}(),
		"changeAdminPassword": e.elsewhere(204, "changes the console account's password", auditRows, login,
			func() *aresp {
				r.freeStep(t)
				return e.b.post("/me/password", map[string]any{"current_password": adminPW, "new_password": adminNewPW, "totp_code": totpNow(e.seed)})
			}),
		"adminTotpSetup": e.elsewhere(200, "starts the console account's authenticator enrolment", `SELECT count(*) FROM ctrlz.admin_users WHERE totp_secret_ct IS NOT NULL`,
			func() {
				e.prepare(false)
				e.b = r.browser()
				e.b.login(adminPW, "").want(200, "")
				e.b.post("/me/password", map[string]any{"current_password": adminPW, "new_password": adminNewPW}).want(204, "")
			},
			func() *aresp { return e.b.post("/me/totp/setup", map[string]any{}) }),
		"adminTotpConfirm": e.elsewhere(204, "completes the console account's authenticator enrolment", `SELECT count(*) FROM ctrlz.admin_users WHERE totp_enabled_at IS NOT NULL`,
			func() {
				e.prepare(false)
				e.b = r.browser()
				e.b.login(adminPW, "").want(200, "")
				e.b.post("/me/password", map[string]any{"current_password": adminPW, "new_password": adminNewPW}).want(204, "")
				var setup struct {
					Secret string `json:"secret"`
				}
				e.b.post("/me/totp/setup", map[string]any{}).want(200, "").json(&setup)
				e.seed = seedFromBase32(t, setup.Secret)
			},
			func() *aresp { return e.b.post("/me/totp/confirm", map[string]any{"code": totpNow(e.seed)}) }),

		"listUsers": e.reads(login, "/users", nil),
		"createUser": e.elsewhere(201, "makes a new tenant", `SELECT count(*) FROM ctrlz.tenants`, login,
			func() *aresp { return e.b.post("/users", map[string]any{"phone": nextPhone()}) }),
		"reissueOneTimePassword": {
			Effect: isolation.Changes, Status: 200,
			Arrange: func(w isolation.Who) {
				// The state a re-issue acts on: an admin-issued one-time password, no second factor.
				id := r.env.A
				if w == isolation.B {
					id = r.env.B
				}
				r.env.Exec(t, `UPDATE ctrlz.users SET must_reset = true, password_expires_at = now() + interval '72 hours' WHERE id = $1`, id.User)
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.post("/tenants/"+tenantB()+"/users/"+r.env.B.User.String()+"/one-time-password", map[string]any{}))
			}},

		// P7 B3, claims (6). The seed gives each tenant one active claim, so A and B start alike; a suspension moves B's alone.
		"listIpClaims": {
			Effect: isolation.Shows, Status: 200,
			Arrange: func(w isolation.Who) {
				if w == isolation.B {
					e.login()
				}
			},
			Sees: func() []string { return []string{r.env.B.Prefix} },
			Call: func() isolation.Result { return aresult(e.b.get("/ip-claims?view=all")) },
		},
		"suspendIpClaims": {
			Effect: isolation.Changes, Status: 200,
			Arrange: func(w isolation.Who) {
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "note": "isolation", "items": []map[string]any{{"tenant_id": tenantB(), "claim_id": r.env.B.Claim.String()}}}))
			},
		},
		"liftIpClaim": {
			Effect: isolation.Changes, Status: 200,
			Arrange: func(w isolation.Who) {
				id := r.env.A
				if w == isolation.B {
					id = r.env.B
				}
				r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = $1 AND id = $2`, id.Tenant, id.Claim)
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.post("/tenants/"+tenantB()+"/ip-claims/"+r.env.B.Claim.String()+":lift", map[string]any{"reason": "support"}))
			},
		},

		// GATESETUP (p7-admin-ops 6.4). A range is what this route ends, so each side's seeded claim is first made one of support's.
		"deleteIpClaimRange": {
			Effect: isolation.Changes, Status: 200,
			Arrange: func(w isolation.Who) {
				id := e.of(w)
				r.env.Exec(t, `UPDATE ctrlz.ip_claims SET source = 'admin', proof_method = 'admin' WHERE tenant_id = $1 AND id = $2`, id.Tenant, id.Claim)
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.post("/tenants/"+tenantB()+"/ip-claims/"+r.env.B.Claim.String()+":delete", map[string]any{"reason": "support"}))
			},
		},

		// CLAIMROUTE (p7-admin-ops 6.5). The seeded claims sit in 10.x, a reserved block no range may cover, so each side first gets a fresh public
		// link /32 of its own Endpoint (proven now, so the 24-hour proof holds), and the call makes B's /24 around it. The two sides end in the same shape.
		"addIpClaimRange": e.changes(201, func(w isolation.Who) {
			if w == isolation.B {
				e.login()
			}
			id := e.of(w)
			r.plantClaim(t, id.Tenant, id.Endpoint, fmt.Sprintf("93.184.20%d.9/32", id.Index), "link")
		}, func() *aresp {
			return e.b.post("/tenants/"+tenantB()+"/endpoints/"+r.env.B.Endpoint.String()+"/ip-claims", map[string]any{"cidr": "93.184.202.0/24", "reason": "support", "note": "iso"})
		}),

		// Plans and caps (P7 B4). A plan belongs to no tenant, so its routes are Elsewhere with the audit row as the proof. Each case makes the plan
		// it acts on, so no case depends on what another left, and none moves a plan a seeded tenant is on.
		"listPlans": e.reads(login, "/plans", nil),
		"createPlan": e.elsewhere(201, "makes a plan, which no tenant owns", `SELECT count(*) FROM ctrlz.plans`, login,
			func() *aresp { return e.b.post("/plans", planBody("iso-create")) }),
		"updatePlan": e.elsewhere(200, "edits a plan no seeded tenant is on", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'plan.update'`,
			func() { e.login(); e.id = isoPlan(t, r, "iso-update") },
			func() *aresp { return e.b.put("/plans/"+e.id, planBody("iso-update-2")) }),
		"deletePlan": e.elsewhere(204, "deletes a plan no tenant is on", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'plan.delete'`,
			func() { e.login(); e.id = isoPlan(t, r, "iso-delete") },
			func() *aresp { return e.b.call("DELETE", "/plans/"+e.id, nil) }),
		"makeDefaultPlan": e.elsewhere(200, "moves the default marker, which only a new account reads", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'plan.default'`,
			func() { e.login(); e.id = isoPlan(t, r, "iso-default") },
			func() *aresp { return e.b.post("/plans/"+e.id+":make-default", nil) }),
		"setTenantPlan": {
			Effect: isolation.Changes, Status: 200,
			Arrange: func(w isolation.Who) {
				e.id = isoPlan(t, r, "iso-tenant-plan")
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.put("/tenants/"+tenantB()+"/plan", map[string]any{"plan_id": e.id, "reason": "support"}))
			}},
		"setTenantEntitlements": {
			Effect: isolation.Changes, Status: 200,
			Arrange: func(w isolation.Who) {
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.put("/tenants/"+tenantB()+"/entitlements", entitlementsBody(map[string]any{"max_profiles": 7})))
			}},

		"listInvites": e.reads(login, "/invites", nil),
		"createInvite": e.elsewhere(201, "makes an invite, which belongs to a phone and no tenant", `SELECT count(*) FROM ctrlz.invites`, login,
			func() *aresp { return e.b.post("/invites", map[string]any{"phone": "09125559901"}) }),
		"revokeInvite": e.elsewhere(204, "revokes an invite", `SELECT count(*) FROM ctrlz.invites WHERE revoked_at IS NOT NULL`,
			func() {
				e.login()
				var inv struct {
					ID string `json:"id"`
				}
				e.b.post("/invites", map[string]any{"phone": "09125559902"}).want(201, "").json(&inv)
				e.id = inv.ID
			},
			func() *aresp { return e.b.call("DELETE", "/invites/"+e.id, nil) }),

		// P7 package B2 (p7-admin-ops 5): the routes that act on one account. The harness resets both tenants to the seed before each case; the
		// seed gives each an active account with one passkey-less user, one Endpoint, one profile and one number "to settle after a restore".
		"getTenant": e.reads(login, "/tenants/"+r.env.B.Tenant.String(), func() []string { return []string{r.env.B.Phone} }),
		"suspendTenant": e.changes(200, func(w isolation.Who) { e.login() },
			func() *aresp { return e.b.post("/tenants/"+tenantB()+":suspend", e.act()) }),
		"activateTenant": e.changes(200, func(w isolation.Who) {
			e.login()
			// The seed leaves the number of a restore to settle, which refuses an activation (9.7): the case is about the move, so it is settled.
			r.env.Exec(t, `DELETE FROM ctrlz.restore_phones WHERE tenant_id = $1`, e.of(w).Tenant)
			e.b.post("/tenants/"+e.of(w).Tenant.String()+":suspend", e.act()).want(200, "")
		}, func() *aresp { return e.b.post("/tenants/"+tenantB()+":activate", e.act()) }),
		"setEndpointHold": e.changes(200, func(w isolation.Who) { e.login() },
			func() *aresp {
				return e.b.put("/tenants/"+tenantB()+"/endpoints/"+r.env.B.Endpoint.String()+"/hold", map[string]any{"held": true, "reason": "test", "note": "iso"})
			}),
		"resetUser": e.changes(200, func(w isolation.Who) {
			e.login()
			// A passkey for the user, which a passkeys reset takes (a reset needs something to take).
			r.env.Exec(t, `INSERT INTO ctrlz.webauthn_credentials (tenant_id, user_id, credential_id, public_key, rp_id) VALUES ($1, $2, convert_to('iso-pk-' || gen_random_uuid()::text, 'UTF8'), '\x01'::bytea, 'example.test')`,
				e.of(w).Tenant, e.of(w).User)
		}, func() *aresp {
			return e.b.post("/tenants/"+tenantB()+"/users/"+r.env.B.User.String()+":reset", map[string]any{"kind": "passkeys", "reason": "support", "note": "iso"})
		}),
		"logoutUser": e.changes(200, func(w isolation.Who) { e.login() },
			func() *aresp {
				return e.b.post("/tenants/"+tenantB()+"/users/"+r.env.B.User.String()+":logout", map[string]any{"tokens": true, "reason": "security"})
			}),
		// P8 (p7-admin-ops 5.12): the request needs a password its owner chose, which the seeded user may not hold.
		"changeUserPhone": e.changes(201, func(w isolation.Who) {
			e.login()
			r.env.Exec(t, `UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL WHERE id = $1`, e.of(w).User)
		}, func() *aresp {
			return e.b.post("/tenants/"+tenantB()+"/users/"+r.env.B.User.String()+":change-phone", map[string]any{"phone": "09125559911", "reason": "support"})
		}),
		"cancelUserPhoneChange": e.changes(204, func(w isolation.Who) {
			e.login()
			r.env.Exec(t, `INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
				VALUES ($1, gen_random_uuid(), $2, '+989125559912', now(), now() + interval '72 hours')`, e.of(w).Tenant, e.of(w).User)
		}, func() *aresp {
			return e.b.post("/tenants/"+tenantB()+"/users/"+r.env.B.User.String()+":cancel-phone-change", e.act())
		}),
		"deleteTenant": e.changes(202, func(w isolation.Who) { e.login() },
			func() *aresp {
				return e.b.post("/tenants/"+tenantB()+":delete", map[string]any{"phone": r.env.B.Phone, "keep_analytics": true, "reason": "user_request"})
			}),
		"undeleteTenant": e.changes(200, func(w isolation.Who) {
			e.login()
			e.b.post("/tenants/"+e.of(w).Tenant.String()+":delete", map[string]any{"phone": e.of(w).Phone, "keep_analytics": true, "reason": "test"}).want(202, "")
		}, func() *aresp { return e.b.post("/tenants/"+tenantB()+":undelete", e.act()) }),
		"unlockProfile": e.changes(204, func(w isolation.Who) {
			e.login()
			r.env.Exec(t, `UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'argon2id$seed', lock_message = 'iso', locked_by = $2, locked_at = now() WHERE tenant_id = $1 AND id = $3`,
				e.of(w).Tenant, e.of(w).User, e.of(w).Profile)
		}, func() *aresp {
			return e.b.post("/tenants/"+tenantB()+"/profiles/"+r.env.B.Profile.String()+":unlock", e.act())
		}),
		"listErasures": e.reads(login, "/erasures", nil),
		"renewInvite": e.elsewhere(201, "revokes an invite and makes another for the same number", `SELECT count(*) FROM ctrlz.invites`,
			func() {
				e.login()
				var inv struct {
					ID string `json:"id"`
				}
				e.b.post("/invites", map[string]any{"phone": "09125559903"}).want(201, "").json(&inv)
				e.id = inv.ID
			},
			func() *aresp { return e.b.post("/invites/"+e.id+":renew", nil) }),

		"getRegistration":       e.reads(login, "/settings/registration", nil),
		"getRegistrationImpact": e.reads(login, "/settings/registration/impact?to=open", nil),
		"putRegistration": e.elsewhere(200, console+" (the registration mode)", `SELECT count(*) FROM ctrlz.system_settings WHERE registration_mode = 'open'`,
			// A registration transition job is seeded by the catalog fixture, and while one is in flight the
			// route answers 409 conflict; a refusal proves nothing, so the case starts without it.
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.system_settings SET registration_mode = 'closed'; DELETE FROM ctrlz.admin_jobs;`)
			},
			func() *aresp {
				return e.b.put("/settings/registration", map[string]any{"mode": "open", "open_grace_days": 21})
			}),
		"getWebauthn":       e.reads(login, "/settings/webauthn", nil),
		"getWebauthnImpact": e.reads(login, "/settings/webauthn/impact?rp_id=other.example.test", nil),
		"putWebauthn": e.elsewhere(200, console+" (the passkey RP ID)", `SELECT count(*) FROM ctrlz.webauthn_config WHERE rp_id = 'panel.example.test'`, login,
			func() *aresp {
				return e.b.put("/settings/webauthn", map[string]any{"rp_id": "panel.example.test", "enabled": true})
			}),

		"listSmsGateways": e.reads(login, "/sms/gateways", nil),
		"putSmsGateway": e.elsewhere(200, console+" (a gateway's credentials)", auditRows, login,
			func() *aresp {
				return e.b.put("/sms/gateways/sms_ir", map[string]any{"credentials": map[string]string{"api_key": "key-sms-ir-123456"}, "cost_per_message": "120.5"})
			}),
		"putSmsRouting": e.elsewhere(200, console+" (which gateway sends)", auditRows, gateways,
			func() *aresp {
				return e.b.put("/sms/routing", map[string]any{"primary": "sms_ir", "fallback": "melipayamak"})
			}),
		"testSmsGateway": e.elsewhere(202, "queues a test message in the SMS outbox", `SELECT count(*) FROM ctrlz.sms_outbox`, gateways,
			func() *aresp {
				return e.b.post("/sms/gateways/melipayamak/test", map[string]any{"phone": "09125550006", "template": "otp", "locale": "en"})
			}),
		"getSmsOutbox": e.reads(func() {
			e.login()
			r.env.Scan(t, `SELECT id::text FROM ctrlz.sms_outbox ORDER BY created_at LIMIT 1`, nil, &e.id)
		}, "/sms/outbox/{id}", nil),
		"listSmsTemplates": e.reads(login, "/sms/templates", nil),
		"putSmsTemplate": e.elsewhere(200, console+" (a message template)", auditRows, login,
			func() *aresp {
				return e.b.put("/sms/templates/otp/en", map[string]any{"body": "Your Ctrl Z code is {code}."})
			}),
		"putSmsProviderTemplate": e.elsewhere(200, console+" (a provider's template id)", auditRows, gateways,
			func() *aresp {
				return e.b.put("/sms/gateways/melipayamak/templates/otp/fa", map[string]any{"provider_template_id": "5001", "param_names": []string{"code"}})
			}),
		"getSmsLimits": e.reads(login, "/sms/limits", nil),
		"putSmsLimits": e.elsewhere(200, console+" (the SMS caps)", auditRows,
			func() {
				e.login()
				e.body = map[string]any{}
				e.b.get("/sms/limits").want(200, "").json(&e.body)
			},
			func() *aresp { return e.b.put("/sms/limits", e.body) }),
		"getSmsStats": e.reads(login, "/sms/stats?days=3", nil),
		"listAudit":   e.reads(login, "/audit?limit=5", nil),
		"listAlerts":  e.reads(func() { e.login(); e.alert() }, "/alerts", nil),
		// The node routes (P4). A node is no tenant's: every case succeeds, leaves both tenants' digests as they were
		// and the write it claims is there. The reports route reads claims of both tenants, which is its purpose.
		"listNodeEnrollments": e.reads(login, "/node-enrollments", nil),
		"createNodeEnrollment": e.elsewhere(201, "makes an enrolment token, which belongs to no tenant", `SELECT count(*) FROM ctrlz.node_enrollments`,
			func() { e.login(); r.withInstall(t) },
			func() *aresp { return e.b.post("/node-enrollments", enrollBody) }),
		"confirmNodeEnrollment": e.elsewhere(201, "makes a pending node", `SELECT count(*) FROM ctrlz.nodes`,
			func() {
				e.login()
				r.seedRealNodes(t)
				var fp string
				e.id, fp = r.goodRecord(t, "isolation-confirm", 40)
				e.body = map[string]any{"fingerprint": fp, "name": "isolation"}
			},
			func() *aresp { return e.b.post("/node-enrollments/"+e.id+":confirm", e.body) }),
		"rejectNodeEnrollment": e.elsewhere(204, "rejects an enrolment record", `SELECT count(*) FROM ctrlz.node_enrollments WHERE state = 'rejected'`,
			func() {
				e.login()
				e.id, _ = r.goodRecord(t, "isolation-reject", 41)
			},
			func() *aresp { return e.b.post("/node-enrollments/"+e.id+":reject", nil) }),
		"setNodeEnrollmentSource": e.elsewhere(204, "changes the address of an enrolment record", `SELECT count(*) FROM ctrlz.node_enrollments WHERE bound_ip = '198.51.100.99'`,
			func() {
				e.login()
				r.env.Scan(t, `INSERT INTO ctrlz.node_enrollments (token_hash, expires_at, bound_ip) VALUES (sha256('isolation-source'), now() + interval '15 minutes', '198.51.100.98') RETURNING id::text`, nil, &e.id)
			},
			func() *aresp {
				return e.b.post("/node-enrollments/"+e.id+":source", map[string]any{"bound_ip": "198.51.100.99"})
			}),
		"listNodes":            e.reads(login, "/nodes", nil),
		"getNode":              e.reads(func() { e.login(); e.id = seedNode1 }, "/nodes/{id}", nil),
		"listAddressesGivenUp": e.reads(login, "/nodes/addresses-given-up", nil),
		"getNodeReports":       e.reads(func() { e.login(); e.id = seedNode1 }, "/nodes/{id}/reports", nil),
		// The routes that change membership (P4 R2). Each makes its own nodes with isoNode, which clears the ones an
		// earlier case left, so the four slots are never the reason a case fails.
		"approveNode": e.elsewhere(200, "moves a pending node to active, which no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.approve'`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "pending") },
			func() *aresp { return e.b.post("/nodes/"+e.id+":approve", nil) }),
		"revokeNode": e.elsewhere(200, "revokes a node and queues the node_revoked job, which cleans rows by the nodes' own ids", `SELECT count(*) FROM ctrlz.admin_jobs WHERE kind = 'node_revoked'`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "active") },
			func() *aresp { return e.b.post("/nodes/"+e.id+":revoke", nil) }),
		"removeNode": e.elsewhere(204, "removes a node row", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.remove'`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "active") },
			func() *aresp { return e.b.call("DELETE", "/nodes/"+e.id, nil) }),
		"patchNode": e.elsewhere(200, "renames a node", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.update'`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "active") },
			func() *aresp {
				return e.b.call("PATCH", "/nodes/"+e.id, map[string]any{"name": "iso-renamed", "proxy_blocked": true})
			}),
		"putNodeAddresses": e.elsewhere(200, "moves a node's advertised addresses", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.addresses_change'`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "active") },
			func() *aresp {
				return e.b.put("/nodes/"+e.id+"/addresses", map[string]any{"dns_advertised_ip": "93.184.231.77", "proxy_advertised_ip": "93.184.231.78"})
			}),
		"createNodeDnsRequest": e.elsewhere(202, "asks the hub to hold a node", `SELECT count(*) FROM ctrlz.node_dns_requests`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "active") },
			func() *aresp { return e.b.post("/nodes/"+e.id+"/dns-requests", map[string]any{"kind": "hold"}) }),
		"listPairs": e.reads(login, "/pairs", nil),
		"createPair": e.elsewhere(201, "makes a pair of two nodes", `SELECT count(*) FROM ctrlz.node_pairs`,
			func() {
				e.login()
				r.seedRealNodes(t)
				a, b := r.isoNodes(t)
				e.body = map[string]any{"primary_node_id": a, "fallback_node_id": b}
			},
			func() *aresp { return e.b.post("/pairs", e.body) }),
		"updatePair": e.elsewhere(200, "swaps the roles of a pair", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'pair.update'`,
			func() {
				e.login()
				r.seedRealNodes(t)
				a, b := r.isoNodes(t)
				r.env.Scan(t, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1, $2) RETURNING id::text`, []any{a, b}, &e.id)
				e.body = map[string]any{"primary_node_id": b, "fallback_node_id": a}
			},
			func() *aresp { return e.b.put("/pairs/"+e.id, e.body) }),
		"deletePair": e.elsewhere(204, "dissolves a pair no Endpoint uses", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'pair.delete'`,
			func() {
				e.login()
				r.seedRealNodes(t)
				a, b := r.isoNodes(t)
				r.env.Scan(t, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1, $2) RETURNING id::text`, []any{a, b}, &e.id)
			},
			func() *aresp { return e.b.call("DELETE", "/pairs/"+e.id, nil) }),
		// The counts of 13.1 cross tenants and name none; the route writes nothing.
		"getGlobalPairImpact": e.reads(login, "/settings/global-pair/impact?primary_node_id="+seedNode1+"&fallback_node_id="+seedNode2, nil),
		"putGlobalPair": e.elsewhere(200, "switches the global pair", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'settings.global_pair'`,
			func() {
				e.login()
				r.seedRealNodes(t)
				a, b := r.isoNodes(t)
				// An exit an earlier case left on both seeded nodes would make this switch take a location away, which is refused unless named.
				r.env.Exec(t, `DELETE FROM ctrlz.node_location_configs`)
				r.env.Scan(t, `INSERT INTO ctrlz.node_pairs (primary_node_id, fallback_node_id) VALUES ($1, $2) RETURNING id::text`, []any{a, b}, &e.id)
			},
			func() *aresp { return e.b.put("/settings/global-pair", map[string]any{"pair_id": e.id}) }),
		// The overview, settings and certificate routes (P4 R3). None of them reads or writes a tenant's rows: the one read that
		// crosses tenants is the impact count, which is a number.
		"getOverview":         e.reads(login, "/overview", nil),
		"listFreeDnsCounters": e.reads(login, "/free-dns/counters", nil),
		"getFreeDnsSettings":  e.reads(login, "/settings/free-dns", nil),
		"getDomainSettings":   e.reads(login, "/settings/domain", nil),
		"getDomainImpact":     e.reads(login, "/settings/domain/impact", nil),
		"listCertificates":    e.reads(login, "/certificates", nil),
		"getOpsBackup":        e.reads(login, "/ops/backup", nil),  // P7 B6: reads the host's own rows, which no tenant owns
		"getOpsUpgrade":       e.reads(login, "/ops/upgrade", nil), // P7 C3: the same, and the node rows, which no tenant owns
		"putFreeDnsSettings": e.elsewhere(200, "changes the free DNS switch", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'settings.free_dns'`,
			e.login,
			func() *aresp { return e.b.put("/settings/free-dns", map[string]any{"enabled": false, "qps": 500}) }),
		"putDomainSettings": e.elsewhere(200, "sets the zone of the service", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'settings.domain'`,
			e.login,
			func() *aresp { return e.b.put("/settings/domain", map[string]any{"dns_zone": "dns.isolation.example"}) }),
		"uploadCertificate": e.elsewhere(201, "stores an uploaded certificate, which belongs to no tenant", `SELECT count(*) FROM ctrlz.certificates WHERE source = 'uploaded'`,
			func() {
				e.login()
				ca, _, _ := r.withIntake(t)
				chain, key := ca.leaf(t, 60*24*time.Hour, panelHost)
				e.body = map[string]any{"kind": "panel", "chain_pem": chain, "key_pem": key}
			},
			func() *aresp { return e.b.post("/certificates", e.body) }),
		"retireCertificate": e.elsewhere(204, "retires an uploaded certificate", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'certificate.retire'`,
			func() {
				e.login()
				r.env.Scan(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, source) VALUES ('panel', 'x', now(), now() + interval '30 days', 'active', 'uploaded') RETURNING id::text`, nil, &e.id)
			},
			func() *aresp { return e.b.post("/certificates/"+e.id+":retire", nil) }),
		"serveCertificate": e.elsewhere(200, "chooses an uploaded certificate of the web hosts, which belong to no tenant", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'certificate.serve'`,
			func() {
				e.login()
				ca, _, _ := r.withIntake(t)
				chain, _ := ca.leaf(t, 60*24*time.Hour, panelHost)
				r.env.Scan(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, source) VALUES ('panel', $1, now(), now() + interval '30 days', 'active', 'uploaded') RETURNING id::text`, []any{chain}, &e.id)
			},
			func() *aresp { return e.b.post("/certificates/"+e.id+":serve", nil) }),
		"automaticCertificate": e.elsewhere(200, "clears the choice among the certificates of the web hosts", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'certificate.automatic'`,
			func() {
				e.login()
				// The call has to have a choice to clear: with none it writes nothing, and so claims no audit row.
				r.env.Scan(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, source) VALUES ('panel', 'x', now(), now() + interval '30 days', 'active', 'uploaded') RETURNING id::text`, nil, &e.id)
				r.env.Exec(t, `UPDATE ctrlz.domain_settings SET pinned_panel_cert_id = $1::uuid, pinned_panel_at = now()`, e.id)
			},
			func() *aresp { return e.b.post("/certificates:automatic", map[string]any{"kind": "panel"}) }),
		"ackAlert": e.elsewhere(204, "acknowledges an alert", auditRows,
			func() { e.login(); e.alert() },
			func() *aresp { return e.b.post("/alerts/"+e.id+"/ack", nil) }),

		// The location and Xray routes (P4b, p4b-proxy 13.1). A node, its exits and the proxy settings belong to no tenant: every case
		// succeeds, leaves both tenants' digests as they were and the write it claims is there.
		"listLocations":       e.reads(login, "/locations", nil),
		"listXrayReleases":    e.reads(login, "/xray/releases", nil),
		"getProxySettings":    e.reads(login, "/settings/proxy", nil),
		"listNodeXrayConfigs": e.reads(func() { e.login(); e.id = seedNode1 }, "/nodes/{id}/xray-configs", nil),
		"parseXrayText": {
			Effect: isolation.Shows, Status: 200,
			Reason: "checks a pasted text against a node's release and writes nothing; the answer holds no row of a tenant",
			Arrange: func(w isolation.Who) {
				if w == isolation.B {
					e.login()
				}
			},
			Call: func() isolation.Result {
				return aresult(e.b.post("/xray-configs:parse", map[string]any{"node_id": seedNode1, "text": xrayFragment("203.0.113.7", "")}))
			}},
		"createXrayConfigs": e.elsewhere(201, "adds an exit to a node, which no tenant owns", `SELECT count(*) FROM ctrlz.node_location_configs`, login,
			func() *aresp { return e.b.post("/nodes/"+seedNode1+"/xray-configs", xrayCreateBody("iso-create")) }),
		"updateXrayConfig": e.elsewhere(200, "changes an exit of a node", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'xray_config.update'`,
			func() { e.login(); e.id = r.xrayCreate(t, e.b, seedNode1, "iso-update").ID },
			func() *aresp {
				return e.b.put("/xray-configs/"+e.id, map[string]any{"location": map[string]any{"country_code": "DE", "city": "Frankfurt"}, "tag": "iso-update", "priority": 5, "enabled": true})
			}),
		"deleteXrayConfig": e.elsewhere(204, "deletes an exit of a node", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'xray_config.delete'`,
			func() { e.login(); e.id = r.xrayCreate(t, e.b, seedNode1, "iso-delete").ID },
			func() *aresp { return e.b.call("DELETE", "/xray-configs/"+e.id, nil) }),
		"revealXrayConfig": e.elsewhere(200, "reads an exit's fragment, which belongs to no tenant", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'xray_config.reveal'`,
			func() { e.login(); e.id = r.xrayCreate(t, e.b, seedNode1, "iso-reveal").ID },
			func() *aresp { return e.b.post("/xray-configs/"+e.id+":reveal", nil) }),
		"copyXrayConfigs": e.elsewhere(201, "copies an exit to another node", `SELECT count(*) FROM ctrlz.node_location_configs`,
			func() { e.login(); e.id = r.xrayCreate(t, e.b, seedNode1, "iso-copy").ID },
			func() *aresp {
				return e.b.post("/nodes/"+seedNode1+"/xray-configs:copy", map[string]any{"to_node_id": seedNode2, "ids": []string{e.id}})
			}),
		"putProxySettings": e.elsewhere(200, "changes the grant width", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'settings.proxy'`, login,
			func() *aresp {
				return e.b.put("/settings/proxy", map[string]any{"grant_width": "carrier", "probe_urls": []string{"http://probe.example.org/204"}})
			}),
		// The resolver and bind address routes (P4b B10, p4b-proxy 8, 9.1, 13.1): a node's resolver rows and bind addresses belong to no tenant.
		"getNodeResolver": e.reads(func() { e.login(); e.id = seedNode1 }, "/nodes/{id}/resolver", nil),
		"putNodeResolver": e.elsewhere(200, "replaces a node's resolver rows, which no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.resolver_update'`, login,
			func() *aresp { return e.b.put("/nodes/"+seedNode1+"/resolver", resolverBody()) }),
		"putNodeBindAddresses": e.elsewhere(200, "moves a node's bind addresses, which no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.bind_change'`,
			func() { e.login(); r.seedRealNodes(t); e.id = r.isoNode(t, "active") },
			func() *aresp {
				return e.b.put("/nodes/"+e.id+"/bind-addresses", map[string]any{"dns_bind_ip": "10.77.0.1", "proxy_bind_ip": "10.77.0.2"})
			}),
		// The P6 operations routes (p6-ops 10.1). Updates, bundles, uploads, trust, ACME and certificates are the console's: no tenant owns a row
		// of any of them, so each write case is that it succeeds, moves the row it claims and leaves both tenants' digests as they were.
		// With an answered rollback and a current version, so that the route reads every table it says the rows from, as the admin role.
		"listUpdates": e.reads(func() {
			catRestorable()
			r.env.Exec(t, `INSERT INTO ctrlz.bundle_requests (action, kind, version, done_at, result_code) VALUES ('rollback', 'filters', 1, now(), 'held')`)
		}, "/updates", nil),
		"setUpdateEnabled": e.elsewhere(200, "switches an update class, which no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'update.class'`,
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.update_status SET enabled = true WHERE class = 'filters'`)
			},
			func() *aresp { return e.b.put("/updates/filters", map[string]any{"enabled": false}) }),
		"fetchUpdate": e.elsewhere(202, "asks the worker to fetch a class, a row no tenant owns", `SELECT count(*) FROM ctrlz.bundle_requests WHERE action = 'fetch'`,
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.update_status SET online = true WHERE class = 'filters'`)
			},
			func() *aresp { return e.b.post("/updates/filters:fetch", nil) }),
		"listBundles": e.reads(login, "/bundles", nil),
		"activateBundle": e.elsewhere(202, "asks the worker to activate a staged bundle", `SELECT count(*) FROM ctrlz.bundle_requests WHERE action = 'activate'`,
			func() { e.login(); e.id = isoBundle(t, r, "node", 91, "staged") },
			func() *aresp { return e.b.post("/bundles/"+e.id+":activate", nil) }),
		"rollbackBundle": e.elsewhere(202, "asks the worker to roll a catalog kind back", `SELECT count(*) FROM ctrlz.bundle_requests WHERE action = 'rollback'`,
			func() {
				e.login()
				r.env.Exec(t, `DELETE FROM ctrlz.bundles WHERE kind = 'geoip'`)
				// One rollback of a kind waits at a time, so the one an earlier run of this arrange queued goes first.
				r.env.Exec(t, `DELETE FROM ctrlz.bundle_requests WHERE action = 'rollback' AND kind = 'geoip'`)
				isoBundle(t, r, "geoip", 90, "previous")
				e.id = isoBundle(t, r, "geoip", 91, "active")
			},
			func() *aresp { return e.b.post("/bundles/"+e.id+":rollback", nil) }),
		"getBundleUpload": e.reads(func() {
			e.login()
			r.env.Exec(t, `DELETE FROM ctrlz.bundle_uploads`)
			r.env.Exec(t, `INSERT INTO ctrlz.bundle_uploads (admin_id, size_bytes, sha256) VALUES ($1, 10, decode(repeat('ab', 32), 'hex'))`, seedAdmin)
		}, "/bundle-uploads", nil),
		"startBundleUpload": e.elsewhere(201, "opens an upload, a row no tenant owns", `SELECT count(*) FROM ctrlz.bundle_uploads`,
			func() { e.withInbox(); r.env.Exec(t, `DELETE FROM ctrlz.bundle_uploads`) },
			func() *aresp {
				return e.b.post("/bundle-uploads", map[string]any{"size_bytes": 5, "sha256": isoSHA("hello")})
			}),
		"putBundleChunk": e.elsewhere(200, "counts a chunk of the admin's own upload", `SELECT coalesce(sum(next_chunk), 0) FROM ctrlz.bundle_uploads`,
			func() { e.withInbox(); e.id = e.startUpload("hello") },
			func() *aresp {
				return e.b.call("PUT", "/bundle-uploads/"+e.id+"/chunks/0", []byte("hello"), map[string]string{"Content-Type": "application/octet-stream"})
			}),
		"finishBundleUpload": e.elsewhere(202, "hands the finished file to the worker", `SELECT count(*) FROM ctrlz.bundle_uploads WHERE state = 'received'`,
			func() {
				e.withInbox()
				e.id = e.startUpload("hello")
				e.b.call("PUT", "/bundle-uploads/"+e.id+"/chunks/0", []byte("hello"), map[string]string{"Content-Type": "application/octet-stream"}).want(200, "")
			},
			func() *aresp { return e.b.post("/bundle-uploads/"+e.id+":finish", nil) }),
		"deleteBundleUpload": e.elsewhere(204, "drops the admin's own open upload", `SELECT 1 - count(*) FROM ctrlz.bundle_uploads WHERE state = 'open'`,
			func() { e.withInbox(); e.id = e.startUpload("hello") },
			func() *aresp { return e.b.call("DELETE", "/bundle-uploads/"+e.id, nil) }),
		"getNodeBundles": e.reads(func() { e.login(); e.id = seedNode1 }, "/nodes/{id}/bundles", nil),
		"fetchNodeBundle": e.elsewhere(202, "writes the want of a node, a row no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'node.bundle_fetch'`,
			func() { e.login(); isoBundle(t, r, "xray", 95, "staged") },
			func() *aresp {
				return e.b.post("/nodes/"+seedNode1+"/bundles:fetch", map[string]any{"kind": "xray", "version": 95})
			}),
		"getTrust": e.reads(func() {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "root.json"), []byte(`{"version":"1","expiresAt":"4102444800","threshold":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			r.h = r.handler(t, func(d *Deps) { d.Trust = bundleroot.New(dir) })
			e.login()
		}, "/trust", nil),
		"getAcmeSettings": e.reads(login, "/settings/acme", nil),
		"putAcmeSettings": e.elsewhere(200, "changes the ACME switch, a row no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'acme.settings'`,
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.acme_settings SET enabled = false, auto_panel = false, auto_admin = false`)
			},
			func() *aresp {
				return e.b.put("/settings/acme", map[string]any{"enabled": true, "ca": "letsencrypt", "auto_panel": false, "auto_admin": false})
			}),
		"acceptAcmeTerms": e.elsewhere(200, "accepts a CA's terms, a row no tenant owns", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'acme.terms_accepted'`,
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.acme_accounts SET state = 'terms', terms_url = 'https://ca.example.test/terms', accepted_terms_url = NULL WHERE ca = 'letsencrypt'`)
			},
			func() *aresp {
				return e.b.post("/acme/accounts/letsencrypt:accept-terms", map[string]any{"terms_url": "https://ca.example.test/terms"})
			}),
		"deactivateAcmeAccount": e.elsewhere(202, "asks for an ACME account to be deactivated", `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'acme.account_deactivate'`,
			func() {
				e.login()
				r.env.Exec(t, `UPDATE ctrlz.acme_accounts SET state = 'ready', kid_url = 'https://acme.example.test/acct/1', deactivate_requested_at = NULL WHERE ca = 'letsencrypt'`)
			},
			func() *aresp { return e.b.post("/acme/accounts/letsencrypt:deactivate", nil) }),
		"listAcmeOrders": e.reads(login, "/acme/orders", nil),
		"issueCertificate": e.elsewhere(202, "queues an order, a row no tenant owns", `SELECT count(*) FROM ctrlz.acme_orders`,
			func() {
				e.login()
				r.env.Exec(t, `DELETE FROM ctrlz.acme_orders`)
				r.env.Exec(t, `UPDATE ctrlz.acme_accounts SET state = 'ready', kid_url = 'https://acme.example.test/acct/1', deactivate_requested_at = NULL WHERE ca = 'letsencrypt'`)
				r.env.Exec(t, `UPDATE ctrlz.acme_settings SET enabled = true, ca = 'letsencrypt', auto_panel = true, caa_panel_seen_at = now(), caa_claim_seen_at = now(), caa_panel_seen_for = $1`,
					certcheck.CAASubject(certcheck.Panel, panelHost, "https://acme.example.test/acct/1"))
			},
			func() *aresp {
				return e.b.post("/certificates:issue", map[string]any{"kind": "panel", "purpose": "issue"})
			}),
		"revokeCertificate": e.elsewhere(202, "asks for an issued row to be revoked", `SELECT count(*) FROM ctrlz.certificate_revocations`,
			func() {
				e.login()
				r.env.Scan(t, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, names, source, issue_slot)
VALUES ('panel', 'x', decode('00', 'hex'), now() - interval '1 day', now() + interval '60 days', 'active', ARRAY['panel.example.test'], 'issued', 1) RETURNING id::text`, nil, &e.id)
			},
			func() *aresp {
				return e.b.post("/certificates/"+e.id+":revoke", map[string]any{"reason": "superseded"})
			}),

		// The catalogue (p6-catalog 15.1). Every operation is the console's, over content that no tenant owns.
		"getCatalogStatus":     e.reads(login, "/catalog/status", nil),
		"listCatalogSources":   e.reads(func() { catClear(); r.env.Exec(t, catSource) }, "/catalog/sources", nil),
		"listCatalogRevisions": e.reads(login, "/catalog/sources/base/revisions", nil),
		"getCatalogRevision":   e.reads(catRevision("held"), "/catalog/revisions/{id}", nil),
		"listCatalogVersions":  e.reads(login, "/catalog/versions", nil),
		"getCatalogVersion":    e.reads(catVersions, "/catalog/versions/990001", nil),
		"getCatalogRequest": e.reads(func() {
			catClear()
			r.env.Scan(t, `INSERT INTO ctrlz.catalog_requests (kind, params_sha256) VALUES ('rebuild', decode(repeat('cd', 32), 'hex')) RETURNING id::text`, nil, &e.id)
		}, "/catalog/requests/{id}", nil),
		"listCatalogFilterRows":  e.reads(login, "/catalog/filters", nil),
		"listCatalogServiceRows": e.reads(login, "/catalog/services", nil),
		"getCatalogServiceRow":   e.reads(func() { e.login(); r.env.Exec(t, catService) }, "/catalog/services/iso-svc", nil),
		"listCatalogListRows":    e.reads(login, "/catalog/lists/protected", nil),
		"listCatalogOverrides":   e.reads(login, "/catalog/overrides", nil),
		"getCatalogCoverage":     e.reads(login, "/catalog/coverage", nil),
		"getCatalogGeoip":        e.reads(login, "/catalog/geoip", nil),
		"lookupCatalogGeoip": e.reads(func() {
			r.h = r.handler(t, func(d *Deps) { d.GeoIP = &fakeGeo{} })
			e.login()
		}, "/catalog/geoip/lookup?addr=192.0.2.1", nil),

		"setCatalogSourceEnabled": e.elsewhere(200, "switches a source of the catalogue, a row no tenant owns", audited("catalog.source"),
			func() { catClear(); r.env.Exec(t, catSource) },
			func() *aresp {
				return e.b.call("PATCH", "/catalog/sources/hagezi%2Flight", map[string]any{"enabled": false})
			}),
		"acceptCatalogRevision": e.elsewhere(202, "asks the worker to accept a held revision", audited("catalog.request"), catRevision("held"),
			func() *aresp { return e.b.post("/catalog/revisions/"+e.id+":accept", map[string]any{}) }),
		"rejectCatalogRevision": e.elsewhere(202, "asks the worker to reject a held revision", audited("catalog.request"), catRevision("held"),
			func() *aresp { return e.b.post("/catalog/revisions/"+e.id+":reject", map[string]any{}) }),
		"reopenCatalogRevision": e.elsewhere(202, "asks the worker to offer a rejected revision again", audited("catalog.request"), catRevision("rejected"),
			func() *aresp { return e.b.post("/catalog/revisions/"+e.id+":reopen", map[string]any{}) }),
		"rebuildCatalog": e.elsewhere(202, "asks the worker for a build", audited("catalog.request"), catClear, post("/catalog/versions:rebuild", map[string]any{})),
		"restoreCatalog": e.elsewhere(202, "asks the worker to return to the previous version", audited("catalog.request"), catRestorable,
			post("/catalog/versions:restore", map[string]any{})),
		"checkCatalogServices": e.elsewhere(202, "asks the worker to check the domains", audited("catalog.request"), catClear, post("/catalog/services:check", nil)),
		"createCatalogService": e.elsewhere(201, "writes the overrides of a new service", audited("catalog.override_add"), catClear,
			post("/catalog/services", map[string]any{"slug": "iso-new", "category": "video", "name_en": "Iso", "name_fa": "ایزو", "iranian": false, "risk": false,
				"domains": []map[string]string{{"pattern": "iso-new.example.test", "kind": "domain"}}})),
		"patchCatalogService": e.elsewhere(200, "writes the override of a change to a service", audited("catalog.override_add"),
			func() { catClear(); r.env.Exec(t, catService) },
			func() *aresp {
				return e.b.call("PATCH", "/catalog/services/iso-svc", map[string]any{"name_en": "Renamed"})
			}),
		"editCatalogServiceDomains": e.elsewhere(200, "writes the overrides of a change to a service's domains", audited("catalog.override_add"),
			func() { catClear(); r.env.Exec(t, catService) },
			post("/catalog/services/iso-svc/domains", map[string]any{"add": []map[string]string{{"pattern": "iso-two.example.test", "kind": "domain"}}})),
		"editCatalogList": e.elsewhere(200, "writes the override of a change to a list", audited("catalog.override_add"), catClear,
			post("/catalog/lists/protected", map[string]any{"add": []map[string]string{{"pattern": "iso.example.test", "note": "x"}}})),
		"deleteCatalogOverride": e.elsewhere(204, "takes back an override", audited("catalog.override_delete"),
			func() {
				catClear()
				r.env.Scan(t, `INSERT INTO ctrlz.catalog_overrides (target, key, op) VALUES ('protected', 'iso.example.test', 'add') RETURNING id::text`, nil, &e.id)
			},
			func() *aresp { return e.b.call("DELETE", "/catalog/overrides/"+e.id, nil) }),
	}
}

// alert plants an open alert and remembers its id.
func (e *admIso) alert() {
	t := e.t()
	e.r.env.Exec(t, `DELETE FROM ctrlz.alerts`)
	e.r.env.Scan(t, `INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('warning', 'test_open', '{}') RETURNING id::text`, nil, &e.id)
}

// isoBundle inserts a bundle row for the isolation cases and returns its id. The kind is cleared of the state first, so the one-active and
// one-previous indexes of the table never refuse the arrangement.
func isoBundle(t *testing.T, r *rig, kind string, version int, state string) string {
	t.Helper()
	if state == "active" || state == "previous" {
		r.env.Exec(t, `DELETE FROM ctrlz.bundles WHERE kind = $1 AND state = $2`, kind, state)
	}
	var id string
	r.env.Scan(t, `INSERT INTO ctrlz.bundles (kind, version, sha256, store_ref, state, origin, signer, manifest_sha256, size_bytes)
VALUES ($1, $2, decode(repeat('ab', 32), 'hex'), $4, $3, 'upload', 'panel', decode(repeat('cd', 32), 'hex'), 10) RETURNING id::text`,
		[]any{kind, version, state, fmt.Sprintf("%s/%d", kind, version)}, &id)
	return id
}

// isoSHA is the hex SHA-256 of text.
func isoSHA(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// withInbox gives the handler an inbox directory of its own, as the admin process has one when the inbox is mounted, and signs in.
func (e *admIso) withInbox() {
	dir := e.t().TempDir()
	e.r.h = e.r.handler(e.t(), func(d *Deps) { d.InboxDir = dir })
	e.login()
}

// startUpload opens the admin's one upload for the bytes of text and returns its id. Any older upload goes first (one is open at a time).
func (e *admIso) startUpload(text string) string {
	e.r.env.Exec(e.t(), `DELETE FROM ctrlz.bundle_uploads`)
	var c struct {
		ID string `json:"id"`
	}
	e.b.post("/bundle-uploads", map[string]any{"size_bytes": len(text), "sha256": isoSHA(text)}).want(201, "").json(&c)
	return c.ID
}

// planBody is a whole plan the document accepts; name is the one field a case varies.
func planBody(name string) map[string]any {
	return map[string]any{"name": name, "description": "Isolation case", "max_profiles": 5, "max_endpoints": 6, "max_clients_per_endpoint": 7, "max_authorized_ips": 8,
		"max_api_tokens": 9, "max_rules_per_request": 10, "max_rules_per_profile": 11, "max_wildcards_per_profile": 12, "max_realtime_sessions": 2,
		"max_publishes_per_hour": 13, "max_ip_claims": 14, "max_log_rows_per_day": 15}
}

// entitlementsBody is the whole row of own limits: every limit null (the plan value) but those the case names.
func entitlementsBody(set map[string]any) map[string]any {
	body := map[string]any{"reason": "payment", "note": "isolation case"}
	for _, k := range store.LimitOrder() {
		body[k] = set[k]
	}
	return body
}

// isoPlan makes (or finds) a plan of the given name with the default plan's limits, and returns its id. It is a superuser write: the case is of
// the route, not of how a plan gets there.
func isoPlan(t *testing.T, r *rig, name string) string {
	t.Helper()
	var id string
	r.env.Scan(t, `INSERT INTO ctrlz.plans (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens,
  max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims)
SELECT $1::text, '', false, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request,
  max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims FROM ctrlz.plans WHERE is_default
ON CONFLICT (name) DO UPDATE SET description = '' RETURNING id::text`, []any{name}, &id)
	return id
}
