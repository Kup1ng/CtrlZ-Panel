import type {InviteRow} from "../admin/hooks/invites.ts";
import {errorBody} from "./fixtures.ts";
import type {MockCall, MockHandler, MockKey, MockReply} from "./mock.ts";
import {
  accountPlanFixture,
  backupFixture,
  LIMIT_KEYS,
  maintenanceFixture,
  p7Id,
  planFixture,
  plusPlanFixture,
  tenantBFixture,
  tenantFixture,
  upgradeFixture,
  type AccountPlan,
  type AdminAnnouncement,
  type AdminErasure,
  type AdminFeedbackItem,
  type AdminIpClaim,
  type BackupView,
  type FeedbackItem,
  type MaintenanceSettings,
  type Plan,
  type TenantView,
  type UpgradeView,
} from "./p7Fixtures.ts";

// The mock of every P7 admin route of p7-admin-ops 4 and of the two tenant routes of 7.4 and 8.2, for the e2e specs in mock mode (spec 17.1) and for the unit
// tests. Like the node and the operations mock it is a small model and not a copy of the routes: it keeps the tenants, plans, claims, erasures,
// announcements, the maintenance banner, the feedback and the two read-only host pages in memory and answers each route from them with the refusals the
// document names, so a page can be driven through a whole flow. The routes of B2 to B6 replace it page by page; nothing here is a source of truth for a
// status or a code that the contract states. The rules it keeps are the ones a page shows:
//   - a write needs the fresh TOTP window only when `freshRequired` is set (the window opens on `POST /auth/totp/fresh`);
//   - `:delete` and the re-issue ask a step-up token on every call (`stepUp`, D88): without the header `x-ctrlz-step-up` they answer 403 `step_up_required`;
//   - a route of a tenant takes the tenant of its path only: a child id of another tenant is 404 and nothing of that tenant moves (13.1);
//   - a reset of the password for a user with no second factor is `use_forgot_password`, a re-issue for a user with one is `password_not_one_time`, a reset of
//     another kind inside 24 hours is `reset_too_soon`, and the 51st reset of a day is `reset_daily_limit` (5.3);
//   - at most 20 deletions a day, an undo only while `undo_until` is ahead, a plan in use or the default cannot be deleted, an announcement that has started
//     takes new texts and a new end only.

export type P7MockState = {
  tenants: TenantView[];
  plans: Plan[];
  claims: AdminIpClaim[];
  erasures: AdminErasure[];
  announcements: AdminAnnouncement[];
  maintenance: MaintenanceSettings;
  feedback: AdminFeedbackItem[];
  invites: InviteRow[];
  backup: BackupView;
  upgrade: UpgradeView;
  /** The tenants whose phone is not settled: `:activate` is 409 `phone_unsettled` for them (5.2). */
  unsettled: string[];
  /** When each user last had a reset, and of which kind, for `reset_too_soon`. */
  lastReset: Record<string, {kind: string; at: number}>;
  resetsToday: number;
  deletesToday: number;
  freshRequired: boolean;
  fresh: boolean;
  stepUp: boolean;
  /** The writes the mock took, in order, as `"METHOD /path"`. */
  writes: string[];
  /** The bodies of the writes, by `"METHOD /path"`, for a spec that checks what was sent. */
  bodies: Record<string, unknown[]>;
  /** The paths of the reads of a tenant's data, to prove that a page of A never asked for B. */
  tenantReads: string[];
};

const fail = (status: number, code: string, extra: Record<string, unknown> = {}): MockReply => ({status, body: errorBody(code, extra as never)});
const ok = (body: unknown, status = 200): MockReply => ({status, body});
const DAY_MS = 86_400_000;
/** The seven days in which a deletion can be taken back (p7-admin-ops 5.11). */
const GRACE_MS = 7 * DAY_MS;
export const RESET_DAILY_MAX = 50;
export const DELETE_DAILY_MAX = 20;
export const ANNOUNCEMENT_LIVE_LIMIT = 20;
export const PLAN_COUNT_LIMIT = 50;
export const STEP_UP_TOKEN = "step-up-fixture";

export function p7MockState(over: Partial<P7MockState> = {}): P7MockState {
  return {
    tenants: [tenantFixture(), tenantBFixture()],
    plans: [planFixture({tenants: 1}), plusPlanFixture({tenants: 1})],
    claims: [],
    erasures: [],
    announcements: [],
    maintenance: maintenanceFixture(),
    feedback: [],
    invites: [],
    backup: backupFixture(),
    upgrade: upgradeFixture(),
    unsettled: [],
    lastReset: {},
    resetsToday: 0,
    deletesToday: 0,
    freshRequired: false,
    fresh: false,
    stepUp: false,
    writes: [],
    bodies: {},
    tenantReads: [],
    // A copy: the writes of the mock change the rows in place, and a spec that builds its fixtures once for the whole file (a describe-level `const`) would
    // otherwise hand the next test of the same worker rows that an earlier test already approved, suspended or closed.
    ...structuredClone(over),
  };
}

/** The segment of the path at `index`, with a `:verb` cut off. `/tenants/<id>:suspend` has the tenant at 2. */
const seg = (call: MockCall, index: number): string => call.path.split("/")[index]!.split(":")[0]!;
const tenantOf = (call: MockCall): string => seg(call, 2);

function paged<T>(rows: T[], call: MockCall): MockReply {
  const limit = Math.min(Number(call.query.get("limit")) || 50, 100);
  const from = Number(call.query.get("cursor")) || 0;
  return ok({items: rows.slice(from, from + limit), ...(from + limit < rows.length ? {next_cursor: String(from + limit)} : {})});
}

/** An IPv4 prefix as an address word and a width, or nothing when it is not one with no host bits. Enough for the range rules of the model. */
function cidrOf(text: string): {address: number; bits: number} | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(text);
  if (!m) return undefined;
  const octets = m.slice(1, 5).map(Number);
  const bits = Number(m[5]);
  if (octets.some((o) => o > 255) || bits > 32) return undefined;
  const address = octets.reduce((acc, o) => ((acc << 8) | o) >>> 0, 0);
  const host = bits === 32 ? 0 : 2 ** (32 - bits) - 1;
  return (address & host) === 0 ? {address, bits} : undefined;
}
/** Whether `inner` lies inside `outer`. */
const within = (inner: {address: number; bits: number}, outer: {address: number; bits: number}): boolean =>
  inner.bits >= outer.bits && (outer.bits === 0 || ((inner.address ^ outer.address) >>> (32 - outer.bits)) === 0);

const digits = (text: string) => text.replace(/[^0-9]/g, "");
/** Any spelling of an Iranian number (`0912…`, `98912…`, `+98 912…`) is the same number to the server (5.4); the mock reads the national part. */
const national = (text: string) => digits(text).replace(/^(?:98|0)/, "");

export function createP7Mock(initial: Partial<P7MockState> = {}): {state: P7MockState; handlers: Record<MockKey, MockHandler>} {
  const state = p7MockState(initial);

  const tenant = (id: string) => state.tenants.find((t) => t.tenant_id === id);
  const plan = (id: string) => state.plans.find((p) => p.id === id);

  /** A write: the fresh window, the step-up token where the route asks it, the refusal of the model, and a record of what went through. */
  const write =
    (key: string, run: (call: MockCall) => MockReply, options: {stepUp?: boolean} = {}): MockHandler =>
    (call) => {
      if (state.freshRequired && !state.fresh) return fail(403, "totp_fresh_required");
      if (options.stepUp && state.stepUp && call.headers["x-ctrlz-step-up"] !== STEP_UP_TOKEN) return fail(403, "step_up_required");
      const reply = run(call);
      if ((reply.status ?? 200) < 400) {
        state.writes.push(key);
        (state.bodies[key] ??= []).push(call.body);
      }
      return reply;
    };

  /** Counts of what a tenant uses are not modelled: the limits of a view are rebuilt from the plan and the overrides, and `used` stays. */
  const rebuild = (t: TenantView) => {
    const p = plan(t.plan_id)!;
    t.plan_name = p.name;
    t.limits = t.limits.map((l) => ({...l, limit: t.entitlements[l.key] ?? p[l.key], custom: t.entitlements[l.key] !== null}));
    t.has_overrides = LIMIT_KEYS.some((k) => t.entitlements[k] !== null);
  };

  const recount = () => {
    for (const p of state.plans) p.tenants = state.tenants.filter((t) => t.plan_id === p.id).length;
  };

  const held = (t: TenantView) => t.admin_hold || t.endpoints.some((e) => e.admin_hold) || t.claims.some((c) => c.state === "suspended");

  const userRow = (t: TenantView) => ({
    tenant_id: t.tenant_id,
    user_id: t.user_id,
    phone_e164: t.phone_e164,
    tenant_status: t.status,
    created_at: t.created_at,
    ...(t.last_login_at ? {last_login_at: t.last_login_at} : {}),
    ...(t.security.one_time_password_expires_at ? {one_time_password_expires_at: t.security.one_time_password_expires_at} : {}),
    admin_hold: held(t),
    plan_id: t.plan_id,
    plan_name: t.plan_name,
    has_overrides: t.has_overrides,
    profile_count: t.limits.find((l) => l.key === "max_profiles")?.used ?? 0,
    endpoint_count: t.endpoints.length,
  });

  const handlers: Record<string, MockHandler> = {
    "POST /auth/totp/fresh": (call) => {
      const body = call.body as {for?: unknown} | undefined;
      if (body?.for) return ok({token: STEP_UP_TOKEN, expires_at: "2099-01-01T00:00:00Z"}, 201);
      state.fresh = true;
      return ok({fresh_until: "2099-01-01T00:00:00Z"});
    },

    // ---- users and the tenant's page ----------------------------------------------------------------------------------------------
    "GET /users": (call) => {
      const q = call.query.get("q") ?? "";
      const status = call.query.get("status");
      const planId = call.query.get("plan_id");
      const onlyHeld = call.query.get("held") === "true";
      const erasing = call.query.get("erasing") === "true";
      const sort = call.query.get("sort") ?? "created_desc";
      if (q && !/^[0-9+\-\s()]+$/.test(q) && !/^[0-9a-f-]{36}$/i.test(q)) return fail(422, "validation_failed", {fields: [{name: "q", code: "invalid"}]});
      const rows = state.tenants
        .filter((t) => {
          if (q && !(digits(t.phone_e164).includes(digits(q)) || t.tenant_id === q || t.user_id === q)) return false;
          if (status && t.status !== status) return false;
          if (planId && t.plan_id !== planId) return false;
          if (onlyHeld && !held(t)) return false;
          if (erasing && t.status !== "deleting") return false;
          return true;
        })
        .sort((x, y) =>
          sort === "created_asc" ? x.created_at.localeCompare(y.created_at) : sort === "last_login_desc" ? (y.last_login_at ?? "").localeCompare(x.last_login_at ?? "") : y.created_at.localeCompare(x.created_at),
        );
      return paged(rows.map(userRow), call);
    },
    // A user made by the admin: the plan is the one named in the body, and the default plan when the body has none (the API picks it itself).
    "POST /users": write("POST /users", (call) => {
      const body = call.body as {phone: string; locale: "fa" | "en"; plan_id?: string};
      // The API names a number it cannot read by the top-level code, not by a field (routes_users.go, errInvalidPhone).
      if (!/^(\+98|0)9\d{9}$/.test(body.phone)) return fail(422, "invalid_phone");
      const chosen = body.plan_id === undefined ? state.plans.find((p) => p.is_default) : plan(body.plan_id);
      if (!chosen) return fail(404, "not_found");
      const phone = "+98" + body.phone.replace(/^(\+98|0)/, "");
      if (state.tenants.some((t) => t.phone_e164 === phone)) return fail(409, "phone_unavailable");
      const made = tenantFixture({tenant_id: p7Id(), user_id: p7Id(), phone_e164: phone, locale: body.locale, plan_id: chosen.id, endpoints: [], claims: [], locked_profiles: [], events: [], open_feedback: 0, entitlements: Object.fromEntries(LIMIT_KEYS.map((k) => [k, null])) as TenantView["entitlements"]});
      rebuild(made);
      state.tenants.unshift(made);
      recount();
      return ok({tenant_id: made.tenant_id, user_id: made.user_id, one_time_password: "Fixture-One-Time-9"}, 201);
    }),
    "GET /tenants/{tenant_id}": (call) => {
      state.tenantReads.push(call.path);
      const t = tenant(tenantOf(call));
      return t ? ok(t) : fail(404, "not_found");
    },
    "POST /tenants/{tenant_id}:suspend": write("POST /tenants/{tenant_id}:suspend", (call) => {
      const t = tenant(tenantOf(call));
      if (!t) return fail(404, "not_found");
      if (t.status !== "active") return fail(409, "tenant_state");
      t.status = "suspended";
      t.admin_hold = (call.body as {stop_dns?: boolean}).stop_dns !== false;
      t.events.unshift({id: p7Id(), action: "tenant.suspend", reason: (call.body as {reason: never}).reason, at: new Date().toISOString()});
      return ok(t);
    }),
    "POST /tenants/{tenant_id}:activate": write("POST /tenants/{tenant_id}:activate", (call) => {
      const t = tenant(tenantOf(call));
      if (!t) return fail(404, "not_found");
      if (state.unsettled.includes(t.tenant_id)) return fail(409, "phone_unsettled");
      if (t.status !== "suspended") return fail(409, "tenant_state");
      t.status = "active";
      t.admin_hold = false;
      t.events.unshift({id: p7Id(), action: "tenant.activate", reason: (call.body as {reason: never}).reason, at: new Date().toISOString()});
      return ok(t);
    }),
    "PUT /tenants/{tenant_id}/endpoints/{endpoint_id}/hold": write("PUT /tenants/{tenant_id}/endpoints/{endpoint_id}/hold", (call) => {
      const t = tenant(tenantOf(call));
      const endpoint = t?.endpoints.find((e) => e.id === seg(call, 4));
      if (!t || !endpoint) return fail(404, "not_found");
      endpoint.admin_hold = (call.body as {held: boolean}).held;
      endpoint.admin_state = endpoint.admin_hold ? "hard_disabled" : "enabled";
      return ok(endpoint);
    }),
    "POST /tenants/{tenant_id}/users/{user_id}:reset": write("POST /tenants/{tenant_id}/users/{user_id}:reset", (call) => {
      const t = tenant(tenantOf(call));
      if (!t || t.user_id !== seg(call, 4) || t.status === "deleting") return fail(404, "not_found");
      const kind = (call.body as {kind: "password" | "totp" | "passkeys"}).kind;
      const sec = t.security;
      if (kind === "password") {
        if (sec.one_time_password_expires_at) return fail(409, "use_reissue");
        if (!sec.totp_enabled && !(sec.enforce_passkey && sec.live_passkeys > 0)) return fail(409, "use_forgot_password");
      }
      if (kind === "totp" && !sec.totp_enabled) return fail(409, "nothing_to_reset");
      if (kind === "passkeys" && sec.live_passkeys === 0 && !sec.enforce_passkey) return fail(409, "nothing_to_reset");
      const last = state.lastReset[t.user_id];
      if (last && last.kind !== kind && Date.now() - last.at < DAY_MS) return fail(409, "reset_too_soon", {retry_after_s: Math.ceil((DAY_MS - (Date.now() - last.at)) / 1000)});
      if (state.resetsToday >= RESET_DAILY_MAX) return fail(409, "reset_daily_limit");
      state.resetsToday += 1;
      state.lastReset[t.user_id] = {kind, at: Date.now()};
      const revoked = {revoked_sessions: sec.live_sessions, revoked_tokens: sec.live_api_tokens};
      sec.live_sessions = 0;
      sec.live_api_tokens = 0;
      if (kind === "totp") sec.totp_enabled = false;
      if (kind === "passkeys") {
        sec.live_passkeys = 0;
        sec.enforce_passkey = false;
      }
      if (kind === "password") {
        const expires = new Date(Date.now() + 72 * 3_600_000).toISOString();
        sec.one_time_password_expires_at = expires;
        return ok({one_time_password: "Fixture-One-Time-9", expires_at: expires, ...revoked});
      }
      return ok(revoked);
    }),
    "POST /tenants/{tenant_id}/users/{user_id}/one-time-password": write(
      "POST /tenants/{tenant_id}/users/{user_id}/one-time-password",
      (call) => {
        const t = tenant(tenantOf(call));
        if (!t || t.user_id !== seg(call, 4)) return fail(404, "not_found");
        if (!t.security.one_time_password_expires_at || t.security.totp_enabled) return fail(409, "password_not_one_time");
        const last = state.lastReset[t.user_id];
        if (last && last.kind !== "password" && Date.now() - last.at < DAY_MS) return fail(409, "reset_too_soon");
        if (state.resetsToday >= RESET_DAILY_MAX) return fail(409, "reset_daily_limit");
        state.resetsToday += 1;
        const expires = new Date(Date.now() + 72 * 3_600_000).toISOString();
        t.security.one_time_password_expires_at = expires;
        const revoked = t.security.live_sessions;
        t.security.live_sessions = 0;
        return ok({one_time_password: "Fixture-Reissue-7", expires_at: expires, revoked_sessions: revoked});
      },
      {stepUp: true},
    ),
    "POST /tenants/{tenant_id}/users/{user_id}:logout": write("POST /tenants/{tenant_id}/users/{user_id}:logout", (call) => {
      const t = tenant(tenantOf(call));
      if (!t || t.user_id !== seg(call, 4)) return fail(404, "not_found");
      const withTokens = (call.body as {tokens: boolean}).tokens;
      const counts = {revoked_sessions: t.security.live_sessions, revoked_tokens: withTokens ? t.security.live_api_tokens : 0};
      t.security.live_sessions = 0;
      if (withTokens) t.security.live_api_tokens = 0;
      return ok(counts);
    }),
    "POST /tenants/{tenant_id}:delete": write(
      "POST /tenants/{tenant_id}:delete",
      (call) => {
        const t = tenant(tenantOf(call));
        if (!t) return fail(404, "not_found");
        const body = call.body as {phone: string; keep_analytics: boolean};
        if (national(body.phone) !== national(t.phone_e164)) return fail(422, "validation_failed", {fields: [{name: "phone", code: "mismatch"}]});
        if (t.status === "deleting") return fail(409, "tenant_state");
        if (state.deletesToday >= DELETE_DAILY_MAX) return fail(409, "delete_daily_limit");
        state.deletesToday += 1;
        const erasure: AdminErasure = {id: p7Id(), tenant_id: t.tenant_id, requested_at: new Date().toISOString(), requested_by: "admin", keep_analytics: body.keep_analytics, overdue: false};
        state.erasures.unshift(erasure);
        // Kept for :undelete, which puts a suspended account back as it was.
        const wasSuspended = t.status === "suspended" ? {returns_suspended: true} : {};
        t.status = "deleting";
        t.admin_hold = false;
        t.security.live_sessions = 0;
        t.security.live_api_tokens = 0;
        t.erasure = {requested_at: erasure.requested_at, requested_by: "admin", keep_analytics: body.keep_analytics, undo_until: new Date(Date.now() + GRACE_MS).toISOString(), ...wasSuspended};
        return ok(erasure, 202);
      },
      {stepUp: true},
    ),
    "POST /tenants/{tenant_id}:undelete": write("POST /tenants/{tenant_id}:undelete", (call) => {
      const t = tenant(tenantOf(call));
      if (!t) return fail(404, "not_found");
      const undo = t.erasure?.undo_until;
      if (t.status !== "deleting" || !undo || Date.parse(undo) < Date.now()) return fail(409, "tenant_state");
      t.status = t.erasure?.returns_suspended ? "suspended" : "active";
      delete t.erasure;
      const row = state.erasures.find((e) => e.tenant_id === t.tenant_id && !e.undone_at);
      if (row) row.undone_at = new Date().toISOString();
      return ok(t);
    }, {stepUp: true}),
    "POST /tenants/{tenant_id}/profiles/{profile_id}:unlock": write("POST /tenants/{tenant_id}/profiles/{profile_id}:unlock", (call) => {
      const t = tenant(tenantOf(call));
      if (!t) return fail(404, "not_found");
      const profile = t.locked_profiles.find((p) => p.id === seg(call, 4));
      // A profile of another tenant is no row of this one (404); one that is not locked is 409 `conflict` (5.7).
      if (!profile) return state.tenants.some((o) => o !== t && o.locked_profiles.some((p) => p.id === seg(call, 4))) ? fail(404, "not_found") : fail(409, "conflict");
      t.locked_profiles = t.locked_profiles.filter((p) => p.id !== profile.id);
      return {status: 204};
    }),
    "PUT /tenants/{tenant_id}/plan": write("PUT /tenants/{tenant_id}/plan", (call) => {
      const t = tenant(tenantOf(call));
      if (!t) return fail(404, "not_found");
      const to = plan((call.body as {plan_id: string}).plan_id);
      if (!to) return fail(404, "not_found");
      t.plan_id = to.id;
      rebuild(t);
      recount();
      return ok(t);
    }),
    "PUT /tenants/{tenant_id}/entitlements": write("PUT /tenants/{tenant_id}/entitlements", (call) => {
      const t = tenant(tenantOf(call));
      if (!t) return fail(404, "not_found");
      const body = call.body as Record<string, number | null>;
      // A body that breaks the schema is a 400 `bad_request` on this route, never a 422 `validation_failed` (the contract has no such answer here).
      for (const k of LIMIT_KEYS) {
        if (!(k in body)) return fail(400, "bad_request");
        const value = body[k];
        if (value !== null && (!Number.isInteger(value) || (value as number) < 0)) return fail(400, "bad_request");
      }
      t.entitlements = Object.fromEntries(LIMIT_KEYS.map((k) => [k, body[k] ?? null])) as TenantView["entitlements"];
      rebuild(t);
      return ok(t);
    }),

    // ---- erasures and invites ------------------------------------------------------------------------------------------------------
    "GET /erasures": (call) => {
      const s = call.query.get("state");
      return paged(
        state.erasures.filter((e) => (s === "open" ? !e.done_at && !e.undone_at : s === "done" ? Boolean(e.done_at) : true)),
        call,
      );
    },
    "GET /invites": (call) => {
      const s = call.query.get("state");
      return paged(
        state.invites.filter((i) => !s || i.state === s),
        call,
      );
    },
    "POST /invites": write("POST /invites", (call) => {
      const body = call.body as {phone: string; locale?: "fa" | "en"; ttl_hours?: number};
      if (!/^(\+98|0)9\d{9}$/.test(body.phone)) return fail(422, "invalid_phone");
      const hours = body.ttl_hours ?? 72;
      if (!Number.isInteger(hours) || hours < 1 || hours > 720) return fail(422, "validation_failed", {fields: [{name: "ttl_hours", code: "out_of_range"}]});
      const phone = "+98" + body.phone.replace(/^(\+98|0)/, "");
      if (state.tenants.some((t) => t.phone_e164 === phone)) return fail(409, "phone_unavailable");
      const made: InviteRow = {id: p7Id(), phone_e164: phone, locale: body.locale ?? "fa", state: "pending", created_at: new Date().toISOString(), expires_at: new Date(Date.now() + hours * 3_600_000).toISOString()};
      state.invites.unshift(made);
      // The link is in this answer and in no list, and it ends in a fragment that never reaches a server.
      return ok({id: made.id, link: "https://panel.example.ir/invite#created-fixture"}, 201);
    }),
    "DELETE /invites/{id}": write("DELETE /invites/{id}", (call) => {
      const row = state.invites.find((i) => i.id === seg(call, 2));
      // A used or revoked invite is not revoked again: the route answers 404 for it, as for one that is not there (InviteRevoke affects no row).
      if (!row || row.state === "used" || row.state === "revoked") return fail(404, "not_found");
      row.state = "revoked";
      return {status: 204};
    }),
    "POST /invites/{id}:renew": write("POST /invites/{id}:renew", (call) => {
      const row = state.invites.find((i) => i.id === seg(call, 2));
      if (!row) return fail(404, "not_found");
      if (row.state !== "pending" && row.state !== "expired") return fail(409, "conflict");
      row.state = "revoked";
      const made: InviteRow = {...row, id: p7Id(), state: "pending", created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 72 * 3_600_000).toISOString()};
      state.invites.unshift(made);
      return ok({id: made.id, link: "https://panel.example.ir/invite#renewed-fixture"}, 201);
    }),

    // ---- IP claims -----------------------------------------------------------------------------------------------------------------------
    "GET /ip-claims": (call) => {
      const view = call.query.get("view") ?? "all";
      const only = call.query.get("tenant_id");
      const rows = state.claims.filter((c) => {
        if (only && c.tenant_id !== only) return false;
        if (view === "suspended") return c.state === "suspended";
        return true;
      });
      return paged(rows, call);
    },
    "POST /tenants/{tenant_id}/ip-claims/{claim_id}:lift": write("POST /tenants/{tenant_id}/ip-claims/{claim_id}:lift", (call) => {
      const claim = state.claims.find((c) => c.id === seg(call, 4) && c.tenant_id === tenantOf(call));
      if (!claim) return fail(404, "not_found");
      // A lift never goes back to `active`: another tenant may hold the address now, so the claim is released and the tenant presses the Endpoint link again (6.3).
      if (claim.state !== "suspended") return fail(409, "claim_state");
      claim.state = "released";
      return ok(claim);
    }),
    "POST /tenants/{tenant_id}/ip-claims/{claim_id}:delete": write("POST /tenants/{tenant_id}/ip-claims/{claim_id}:delete", (call) => {
      const claim = state.claims.find((c) => c.id === seg(call, 4) && c.tenant_id === tenantOf(call));
      if (!claim) return fail(404, "not_found");
      // Only a range support made, and only while it is active (6.4): a pressed claim is the user's to delete.
      if (claim.state !== "active" || claim.source !== "admin") return fail(409, "claim_state");
      claim.state = "released";
      return ok(claim);
    }),
    // The admin range (6.5). The model keeps what a page meets: a cidr of IPv4 from /24 to /32 with no host bits (else 422 on `cidr`), a range that holds the
    // lab's node address (93.184.216.0/24, as the server's test nodes) is 409 `ip_unavailable` with the field `node_address`, a press of this Endpoint's link
    // inside the range in the last 24 hours is needed (else 409 `ip_not_proven`), another account's claim in the range is 409 `ip_unavailable`, and the
    // Endpoint's own /32 claims inside the range are released into it. An Endpoint of another tenant is 404 and nothing moves.
    "POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims": write("POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims", (call) => {
      const t = tenant(tenantOf(call));
      const endpoint = t?.endpoints.find((e) => e.id === seg(call, 4));
      if (!t || !endpoint) return fail(404, "not_found");
      const body = call.body as {cidr: string};
      const range = cidrOf(body.cidr);
      if (!range) return fail(422, "validation_failed", {fields: [{name: "cidr", code: "invalid"}]});
      if (range.bits < 24) return fail(422, "validation_failed", {fields: [{name: "cidr", code: "out_of_range"}]});
      if (within(cidrOf("93.184.216.0/24")!, range) || within(range, cidrOf("93.184.216.0/24")!)) {
        return fail(409, "ip_unavailable", {fields: [{name: "cidr", code: "node_address"}]});
      }
      const own = t.claims.filter((c) => c.endpoint_id === endpoint.id && c.state === "active" && c.source === "link" && within(cidrOf(c.cidr)!, range));
      if (!own.some((c) => c.proven_at !== undefined && Date.now() - Date.parse(c.proven_at) < DAY_MS)) return fail(409, "ip_not_proven");
      const others = [...state.tenants.filter((x) => x.tenant_id !== t.tenant_id).flatMap((x) => x.claims), ...state.claims.filter((c) => c.tenant_id !== t.tenant_id)];
      if (others.some((c) => (c.state === "active" || c.state === "suspended") && (within(cidrOf(c.cidr)!, range) || within(range, cidrOf(c.cidr)!)))) return fail(409, "ip_unavailable");
      for (const c of own) c.state = "released";
      const made: AdminIpClaim = {
        id: p7Id(),
        tenant_id: t.tenant_id,
        tenant_phone_e164: t.phone_e164,
        endpoint_id: endpoint.id,
        cidr: body.cidr,
        state: "active",
        source: "admin",
        proven_at: new Date().toISOString(),
        approved_by_admin: false,
        overlaps: false,
        created_at: new Date().toISOString(),
      };
      t.claims.push(made);
      state.claims.push(made);
      t.events.unshift({id: p7Id(), action: "claim.admin_add", reason: (call.body as {reason: never}).reason, at: new Date().toISOString()});
      return ok(made, 201);
    }),
    "POST /ip-claims:suspend": write("POST /ip-claims:suspend", (call) => {
      const items = (call.body as {items: {tenant_id: string; claim_id: string}[]}).items;
      // One to 200 items is the schema's, so the validator answers 400 `bad_request` before the handler runs.
      if (items.length < 1 || items.length > 200) return fail(400, "bad_request");
      return ok({
        results: items.map((item) => {
          const claim = state.claims.find((c) => c.id === item.claim_id && c.tenant_id === item.tenant_id);
          if (!claim) return {...item, outcome: "not_found" as const};
          if (claim.state !== "active") return {...item, outcome: "claim_state" as const};
          claim.state = "suspended";
          return {...item, outcome: "suspended" as const};
        }),
      });
    }),

    // ---- plans ---------------------------------------------------------------------------------------------------------------------------
    "GET /plans": () => ok({items: state.plans}),
    "POST /plans": write("POST /plans", (call) => {
      const body = call.body as Omit<Plan, "id" | "is_default" | "tenants">;
      if (state.plans.length >= PLAN_COUNT_LIMIT) return fail(409, "plan_limit");
      if (state.plans.some((p) => p.name.toLowerCase() === body.name.toLowerCase())) return fail(409, "conflict");
      const made: Plan = {...body, id: p7Id(), is_default: false, tenants: 0};
      state.plans.push(made);
      return ok(made, 201);
    }),
    "PUT /plans/{id}": write("PUT /plans/{id}", (call) => {
      const row = plan(seg(call, 2));
      if (!row) return fail(404, "not_found");
      const body = call.body as Partial<Plan>;
      if (state.plans.some((p) => p.id !== row.id && p.name.toLowerCase() === (body.name ?? "").toLowerCase())) return fail(409, "conflict");
      Object.assign(row, body, {id: row.id, is_default: row.is_default, tenants: row.tenants});
      for (const t of state.tenants) if (t.plan_id === row.id) rebuild(t);
      return ok(row);
    }),
    "DELETE /plans/{id}": write("DELETE /plans/{id}", (call) => {
      const row = plan(seg(call, 2));
      if (!row) return fail(404, "not_found");
      if (row.is_default) return fail(409, "plan_default");
      if (state.tenants.some((t) => t.plan_id === row.id)) return fail(409, "plan_in_use");
      state.plans = state.plans.filter((p) => p.id !== row.id);
      return {status: 204};
    }),
    "POST /plans/{id}:make-default": write("POST /plans/{id}:make-default", (call) => {
      const row = plan(seg(call, 2));
      if (!row) return fail(404, "not_found");
      if (row.is_default) return fail(409, "conflict");
      for (const p of state.plans) p.is_default = p.id === row.id;
      return ok(row);
    }),

    // ---- announcements and the maintenance banner ------------------------------------------------------------------------------------
    "GET /announcements": (call) => {
      const s = call.query.get("state");
      return paged(
        state.announcements.filter((a) => !s || a.state === s),
        call,
      );
    },
    "GET /announcements/reach": (call) => {
      const audience = call.query.get("audience");
      if (audience === "plan") return ok({tenants: state.tenants.filter((t) => t.plan_id === call.query.get("plan_id")).length});
      if (audience === "tenant") return ok({tenants: state.tenants.some((t) => t.tenant_id === call.query.get("tenant_id")) ? 1 : 0});
      return ok({tenants: state.tenants.length});
    },
    "POST /announcements": write("POST /announcements", (call) => {
      const body = call.body as Omit<AdminAnnouncement, "id" | "state" | "created_at" | "updated_at">;
      if (state.announcements.filter((a) => a.state === "live" || a.state === "scheduled").length >= ANNOUNCEMENT_LIVE_LIMIT) return fail(409, "announcement_limit");
      if (body.audience === "plan" && !plan(body.plan_id ?? "")) return fail(404, "not_found");
      if (body.audience === "tenant" && !tenant(body.tenant_id ?? "")) return fail(404, "not_found");
      const start = Date.parse(body.starts_at);
      if (start > Date.now() + 365 * DAY_MS) return fail(422, "validation_failed", {fields: [{name: "starts_at", code: "too_far"}]});
      const now = new Date().toISOString();
      const made: AdminAnnouncement = {...body, id: p7Id(), state: start > Date.now() ? "scheduled" : "live", created_at: now, updated_at: now};
      state.announcements.unshift(made);
      return ok(made, 201);
    }),
    "PUT /announcements/{id}": write("PUT /announcements/{id}", (call) => {
      const row = state.announcements.find((a) => a.id === seg(call, 2));
      if (!row) return fail(404, "not_found");
      const body = call.body as AdminAnnouncement;
      // After the start only the texts and the end change (`announcement_started`, 8.1).
      if (row.state !== "scheduled") {
        const moved = (["audience", "plan_id", "tenant_id", "severity", "banner", "starts_at"] as const).some((k) => body[k] !== row[k]);
        if (moved) return fail(409, "announcement_started");
      }
      Object.assign(row, body, {updated_at: new Date().toISOString()});
      return ok(row);
    }),
    "POST /announcements/{id}:cancel": write("POST /announcements/{id}:cancel", (call) => {
      const row = state.announcements.find((a) => a.id === seg(call, 2));
      if (!row) return fail(404, "not_found");
      if (row.state === "ended" || row.state === "cancelled") return fail(409, "conflict");
      row.state = "cancelled";
      row.cancelled_at = new Date().toISOString();
      return ok(row);
    }),
    "GET /settings/maintenance": () => ok(state.maintenance),
    "PUT /settings/maintenance": write("PUT /settings/maintenance", (call) => {
      const body = call.body as {analytics: boolean; text_fa?: string; text_en?: string; until?: string};
      if (body.until && Date.parse(body.until) > Date.now() + 7 * DAY_MS) return fail(422, "validation_failed", {fields: [{name: "until", code: "too_far_week"}]});
      const ended = body.until !== undefined && Date.parse(body.until) <= Date.now();
      state.maintenance = {...body, active: body.analytics && !ended, updated_at: new Date().toISOString()};
      return ok(state.maintenance);
    }),

    // ---- feedback ------------------------------------------------------------------------------------------------------------------------
    "GET /feedback": (call) => {
      const kind = call.query.get("kind");
      const status = call.query.get("status");
      const only = call.query.get("tenant_id");
      const rows = state.feedback
        .filter((f) => (!kind || f.kind === kind) && (!status || f.status === status) && (!only || f.tenant_id === only))
        .map((f) => ({tenant_id: f.tenant_id, id: f.id, kind: f.kind, status: f.status, excerpt: f.body.slice(0, 200), created_at: f.created_at, updated_at: f.updated_at}));
      return paged(rows, call);
    },
    "GET /tenants/{tenant_id}/feedback/{feedback_id}": (call) => {
      state.tenantReads.push(call.path);
      const item = state.feedback.find((f) => f.id === seg(call, 4) && f.tenant_id === tenantOf(call));
      return item ? ok(item) : fail(404, "not_found");
    },
    "PUT /tenants/{tenant_id}/feedback/{feedback_id}": write("PUT /tenants/{tenant_id}/feedback/{feedback_id}", (call) => {
      const item = state.feedback.find((f) => f.id === seg(call, 4) && f.tenant_id === tenantOf(call));
      if (!item) return fail(404, "not_found");
      const body = call.body as {status: "read" | "closed"; updated_at: string};
      if (body.updated_at !== item.updated_at) return fail(409, "conflict");
      // `new` to `read`; `new`, `read` and `replied` to `closed`; `closed` to `read`. Only a reply makes `replied` (8.2).
      const allowed = body.status === "read" ? item.status === "new" || item.status === "closed" : item.status !== "closed";
      if (!allowed) return fail(409, "conflict");
      item.status = body.status;
      item.updated_at = new Date().toISOString();
      return ok(item);
    }),
    "POST /tenants/{tenant_id}/feedback/{feedback_id}:reply": write("POST /tenants/{tenant_id}/feedback/{feedback_id}:reply", (call) => {
      const item = state.feedback.find((f) => f.id === seg(call, 4) && f.tenant_id === tenantOf(call));
      if (!item) return fail(404, "not_found");
      const body = call.body as {text: string; updated_at: string};
      if (body.updated_at !== item.updated_at) return fail(409, "conflict");
      item.admin_reply = body.text;
      item.replied_at = new Date().toISOString();
      item.status = "replied";
      item.updated_at = item.replied_at;
      return ok(item);
    }),

    // ---- the host pages --------------------------------------------------------------------------------------------------------------------
    "GET /ops/backup": () => ok(state.backup),
    "GET /ops/upgrade": () => ok(state.upgrade),
  };

  return {state, handlers: handlers as Record<MockKey, MockHandler>};
}

// ---- the tenant's side: Account's plan section and the support page ------------------------------------------------------------------------------

export type SupportMockState = {
  plan: AccountPlan;
  items: FeedbackItem[];
  /** The bodies of `POST /feedback`, in order. */
  sent: {kind: string; body: string}[];
  /** `GET /account/plan` answers this status instead of the plan (a failed section). */
  planError: number | null;
  /** `GET /feedback` answers this status. */
  listError: number | null;
};

export function createSupportMock(initial: Partial<SupportMockState> = {}): {state: SupportMockState; handlers: Record<MockKey, MockHandler>} {
  const state: SupportMockState = {plan: accountPlanFixture(), items: [], sent: [], planError: null, listError: null, ...initial};
  const handlers: Record<string, MockHandler> = {
    "GET /account/plan": () => (state.planError ? fail(state.planError, "service_unavailable") : ok(state.plan)),
    "GET /feedback": (call) => {
      if (state.listError) return fail(state.listError, "service_unavailable");
      return paged(
        [...state.items].sort((a, b) => b.created_at.localeCompare(a.created_at)),
        call,
      );
    },
    "POST /feedback": (call) => {
      const body = call.body as {kind: "feature" | "contact"; body: string};
      state.sent.push(body);
      const now = new Date().toISOString();
      state.items.unshift({id: p7Id(), kind: body.kind, status: "new", body: body.body, created_at: now, updated_at: now});
      return {status: 204};
    },
  };
  return {state, handlers: handlers as Record<MockKey, MockHandler>};
}
