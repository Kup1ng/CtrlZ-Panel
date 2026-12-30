import type {APIRequestContext, BrowserContext} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {adminSession, createUser, nextCode, opsTime, PANEL_ORIGIN, readSeed, runOpsRecord, runPsql, signInMadeUser, type MadeUser, type Playwright} from "@ctrlz/ui/testing/stack.ts";

import {p7Text, typeCode} from "./admin-support.ts";
import {dialogOf, headerAction, pickReason} from "./p7-support.ts";

// Stack mode (spec 17.1, 17.7, p7-admin-ops 13.7), the P7 pages of the admin against the real API behind Caddy at https://admin.localhost: suspend and activate, a deletion that
// asks for a fresh code, a plan edited and made the default, a user's plan, the suspension of a claim, a reply to a message of the panel, the unlock of a profile (T-143) and the
// backup page on the rows the host tool writes.
//
// WRITTEN, NOT RUN (Plan.md D69): the Compose stack is not started on the build machine. ci-web.sh step 10f runs it (CTRLZ_WEB_STACK=1), after the seed of scripts/e2e-seed.mjs, and it
// skips itself unless E2E_MODE=stack.
//
//   E2E_MODE=stack E2E_SEED_FILE=<private dir>/seed.json E2E_COMPOSE_ENV=<env file> pnpm exec playwright test e2e/p7.stack.spec.ts
//
// The seeded user is never touched: every case makes its own user through the admin API and signs it in on the panel through the API (two tenants where a rule is about
// isolation, so a write on A is looked for on B). The admin signs in once for the file: a TOTP code is good for one 30 second step, so the one code the file spends besides
// the sign-in is the one the deletion asks for (D88), and a test that spends a code sets a timeout with room for the wait. What a case changes in the shared state of the stack
// (the default plan, a plan it made) is put back in a `finally` block.

test.skip(process.env.E2E_MODE !== "stack", "needs the Compose stack and a seeded admin");

// The refusals under test (a step-up, a conflict, a limit) are logged by Chrome as failed responses, and the guard of 17.2 fails a case on a console error.
test.beforeEach(({guard}) => guard.allowConsole(/status of (403|409|422)/));

const seed = readSeed();
const lang = "en" as const;
const P = (path: string, values?: Record<string, string | number>) => p7Text(lang, path, values);
const e164 = (local: string) => `+98${local.slice(1)}`;

let adminApi: APIRequestContext | undefined;
/** The admin of the seed, signed in once for the whole file. */
async function admin(playwright: Playwright): Promise<APIRequestContext> {
  adminApi ??= await adminSession(playwright, seed);
  return adminApi;
}
test.afterAll(async () => {
  await adminApi?.dispose();
});

/** The session cookie of the admin API on the browser of the case, so the pages are signed in as the same admin. */
async function openAs(context: BrowserContext, api: APIRequestContext) {
  await context.addCookies((await api.storageState()).cookies);
}

/** A client of the panel with its own cookie jar. */
const panelClient = (playwright: Playwright) => playwright.request.newContext({baseURL: PANEL_ORIGIN, ignoreHTTPSErrors: true});

/** A user made by the admin and signed in on the panel, with the client that holds its session. */
async function userOnPanel(playwright: Playwright, api: APIRequestContext): Promise<{made: MadeUser; panel: APIRequestContext}> {
  const made = await createUser(api);
  const panel = await panelClient(playwright);
  await signInMadeUser(panel, made);
  return {made, panel};
}

type TenantView = {status: string; plan_id: string; plan_name: string; locked_profiles: {id: string}[]};
async function tenantOf(api: APIRequestContext, id: string): Promise<TenantView> {
  const response = await api.get(`/api/v1/tenants/${id}`);
  expect(response.status(), `GET /tenants/${id}`).toBe(200);
  return (await response.json()) as TenantView;
}

/** The targets of the audit rows of one action, newest first. */
async function auditTargets(api: APIRequestContext, action: string): Promise<string[]> {
  const response = await api.get(`/api/v1/audit?action=${encodeURIComponent(action)}&limit=100`);
  expect(response.status(), `GET /audit ${action}`).toBe(200);
  return ((await response.json()) as {items: {target?: string}[]}).items.map((row) => row.target ?? "");
}

test("Suspend closes the sign-in of one account and Activate opens it again, each as one audit row, and the other account is untouched", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const panel = await panelClient(playwright);
  try {
    const a = await createUser(api);
    const b = await createUser(api);

    await page.goto(`/${lang}/users/${a.tenantId}`);
    await expect(page.getByRole("heading", {level: 1, name: e164(a.phone)})).toBeVisible();
    await headerAction(page, lang, P("tenant.actions.suspend"));
    const suspend = dialogOf(page, P("tenant.suspend.title"));
    await pickReason(page, lang, suspend, "support");
    await suspend.getByRole("button", {name: P("tenant.suspend.confirm")}).click();
    await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-status", "suspended");
    await expect(page.getByTestId("tenant-suspended-banner")).toBeVisible();

    // The server says the same as the page, the account's own sign-in is refused with the code of a suspension, and the other account is as it was.
    expect((await tenantOf(api, a.tenantId)).status).toBe("suspended");
    const refused = await panel.post("/api/v1/auth/login/password", {data: {phone: a.phone, password: a.oneTime}});
    expect(refused.status()).toBe(403);
    expect(((await refused.json()) as {code?: string}).code).toBe("account_suspended");
    expect((await tenantOf(api, b.tenantId)).status).toBe("active");
    expect(await auditTargets(api, "tenant.suspend")).toContain(`tenant:${a.tenantId}`);
    expect(await auditTargets(api, "tenant.suspend")).not.toContain(`tenant:${b.tenantId}`);

    await headerAction(page, lang, P("tenant.actions.activate"));
    const activate = dialogOf(page, P("tenant.activate.title"));
    await pickReason(page, lang, activate, "support");
    await activate.getByRole("button", {name: P("tenant.activate.confirm")}).click();
    await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-status", "active");
    expect((await tenantOf(api, a.tenantId)).status).toBe("active");
    const opened = await panel.post("/api/v1/auth/login/password", {data: {phone: a.phone, password: a.oneTime}});
    expect(opened.status(), "the account signs in again after Activate").toBe(200);
    expect(await auditTargets(api, "tenant.activate")).toContain(`tenant:${a.tenantId}`);
  } finally {
    await panel.dispose();
  }
});

test("Delete is refused without a code made for it, asks for a fresh one on the page, and moves the account to deleting", async ({page, context, playwright}) => {
  // The code of the step-up waits for a step the sign-in did not use.
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const made = await createUser(api);

  // The sign-in left a fresh window open and the window does not serve a deletion (D88: it asks every time), so the bare call is refused and writes nothing.
  const bare = await api.post(`/api/v1/tenants/${made.tenantId}:delete`, {data: {phone: made.phone, keep_analytics: false, reason: "test"}});
  expect(bare.status()).toBe(403);
  expect(((await bare.json()) as {code?: string}).code).toBe("step_up_required");
  expect((await tenantOf(api, made.tenantId)).status).toBe("active");
  expect(await auditTargets(api, "tenant.delete")).not.toContain(`tenant:${made.tenantId}`);

  await page.goto(`/${lang}/users/${made.tenantId}`);
  await expect(page.getByRole("heading", {level: 1, name: e164(made.phone)})).toBeVisible();
  await headerAction(page, lang, P("tenant.actions.delete"));
  const dialog = dialogOf(page, P("tenant.delete.title"));
  await expect(dialog.getByRole("button", {name: P("tenant.delete.confirm")})).toBeDisabled();
  await pickReason(page, lang, dialog, "legal");
  await dialog.getByTestId("delete-phone").fill(made.phone);
  await dialog.getByRole("button", {name: P("tenant.delete.confirm")}).click();
  await typeCode(page, "totp_code", await nextCode(seed.admin.totp_secret));
  await expect(page.getByTestId("tenant-page")).toHaveAttribute("data-status", "deleting");

  expect(await auditTargets(api, "tenant.delete")).toContain(`tenant:${made.tenantId}`);
  const erasures = await api.get("/api/v1/erasures?limit=100");
  expect(erasures.status()).toBe(200);
  expect(((await erasures.json()) as {items: {tenant_id: string; requested_by: string}[]}).items.find((e) => e.tenant_id === made.tenantId)?.requested_by).toBe("admin");
});

type Plan = {id: string; name: string; is_default: boolean; tenants: number; max_profiles: number};
async function plansOf(api: APIRequestContext): Promise<Plan[]> {
  const response = await api.get("/api/v1/plans");
  expect(response.status(), "GET /plans").toBe(200);
  return ((await response.json()) as {items: Plan[]}).items;
}

test("a plan is edited, made the default and given to a user, and a new default moves nobody who has an account", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const original = (await plansOf(api)).find((p) => p.is_default);
  expect(original, "the stack has a default plan").toBeDefined();
  const name = `E2E plan ${Date.now().toString(36)}`;
  const made = await api.post("/api/v1/plans", {
    data: {
      name,
      description: "Made by the stack spec.",
      max_profiles: 7,
      max_endpoints: 8,
      max_clients_per_endpoint: 9,
      max_authorized_ips: 10,
      max_api_tokens: 11,
      max_rules_per_request: 12,
      max_rules_per_profile: 13,
      max_wildcards_per_profile: 14,
      max_realtime_sessions: 3,
      max_publishes_per_hour: 15,
      max_ip_claims: 16,
      max_log_rows_per_day: 17,
    },
  });
  expect(made.status(), "the plan is made").toBe(201);
  const plan = (await made.json()) as Plan;
  const users: MadeUser[] = [];
  try {
    const first = await createUser(api);
    users.push(first);
    expect((await tenantOf(api, first.tenantId)).plan_id, "a new account takes the default plan").toBe(original!.id);

    // Edit: a limit goes up by two on the page, and the plan on the server says so.
    await page.goto(`/${lang}/plans`);
    await expect(page.getByTestId(`plan-${plan.id}`)).toBeVisible();
    await page.getByTestId(`plan-edit-${plan.id}`).click();
    const editor = dialogOf(page, P("plans.editor.editTitle"));
    await editor.locator('input[name="max_profiles"]').fill("9");
    await editor.getByTestId("plan-save").click();
    await expect.poll(async () => (await plansOf(api)).find((p) => p.id === plan.id)?.max_profiles).toBe(9);

    // Default: the chip moves on the page and on the server, and the account that was made before it stays on the plan it had.
    await page.getByTestId(`plan-make-default-${plan.id}`).click();
    await dialogOf(page, P("plans.defaultDialog.title")).getByTestId("plan-default-confirm").click();
    await expect(page.getByTestId(`plan-${plan.id}`)).toHaveAttribute("data-default", "true");
    expect((await plansOf(api)).filter((p) => p.is_default).map((p) => p.id)).toEqual([plan.id]);
    expect((await tenantOf(api, first.tenantId)).plan_id, "a new default moves nobody").toBe(original!.id);
    const second = await createUser(api);
    users.push(second);
    expect((await tenantOf(api, second.tenantId)).plan_id, "the next account takes the new default").toBe(plan.id);

    // A user's plan: the first account moves to the new plan by the page, and the second one is not asked.
    await page.goto(`/${lang}/users/${first.tenantId}`);
    await page.getByRole("tab", {name: P("tenant.tabs.plan")}).click();
    await page.getByTestId("plan-change").click();
    const change = dialogOf(page, P("tenant.plan.dialog.title"));
    await change.getByRole("button", {name: new RegExp(`${P("tenant.plan.dialog.plan")}$`)}).click();
    await page.getByRole("option", {name}).click();
    await pickReason(page, lang, change, "support");
    await change.getByTestId("plan-confirm").click();
    await expect(page.getByTestId("tenant-plan")).toContainText(name);
    expect((await tenantOf(api, first.tenantId)).plan_id).toBe(plan.id);
    expect(await auditTargets(api, "tenant.plan_change")).toContain(`tenant:${first.tenantId}`);
    expect(await auditTargets(api, "plan.default")).toContain(`plan:${plan.id}`);
  } finally {
    // The shared state of the stack: the default plan first, then the accounts off the plan this case made, then the plan itself.
    await api.post(`/api/v1/plans/${original!.id}:make-default`);
    for (const user of users) await api.put(`/api/v1/tenants/${user.tenantId}/plan`, {data: {plan_id: original!.id, reason: "test"}});
    await api.delete(`/api/v1/plans/${plan.id}`);
    const after = await plansOf(api);
    expect(after.find((p) => p.is_default)?.id, "the default plan is put back").toBe(original!.id);
    expect(after.some((p) => p.id === plan.id), "the plan of the case is deleted").toBe(false);
  }
});

/** The first Endpoint type of the panel and one Endpoint of this user on it, with the profile it needs. Returns the Endpoint's id. */
async function endpointOf(panel: APIRequestContext, tag: string): Promise<string> {
  const profile = await panel.post("/api/v1/profiles", {data: {name: `E2E ${tag}`, kind: "custom"}});
  expect(profile.status(), "the profile the Endpoint needs").toBe(201);
  const profileId = ((await profile.json()) as {profile: {id: string}}).profile.id;
  const types = await panel.get("/api/v1/endpoint-types");
  expect(types.status()).toBe(200);
  const type = ((await types.json()) as {types: {key: string}[]}).types[0]!.key;
  const created = await panel.post("/api/v1/endpoints", {
    data: {type, names: [`E2E ${tag}`], profile_id: profileId},
    headers: {"Idempotency-Key": `e2e-${tag}-${Date.now().toString(36)}`},
  });
  expect(created.status(), "the Endpoint is made").toBe(201);
  return ((await created.json()) as {endpoints: {id: string}[]}).endpoints[0]!.id;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * An active claim of one Endpoint. A claim is made by a press of the Endpoint's claim link from a public address, which the stack cannot give (every request comes from
 * the Docker network), so the row is written as the row of such a press: `link` source and proof, active, proven now. The statement holds no secret.
 */
function claimOf(tenantId: string, endpointId: string, cidr: string): string {
  expect(tenantId).toMatch(UUID);
  expect(endpointId).toMatch(UUID);
  expect(cidr).toMatch(/^[0-9.]+\/32$/);
  const out = runPsql(
    `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at) ` +
      `VALUES ('${tenantId}', '${endpointId}', '${cidr}'::cidr, 'active', 'link', 'link', now()) RETURNING id`,
  ).trim();
  expect(out).toMatch(UUID);
  return out;
}

type PanelClaim = {id: string; cidr: string; state: string};
async function claimsOnPanel(panel: APIRequestContext, endpointId: string): Promise<PanelClaim[]> {
  const response = await panel.get(`/api/v1/endpoints/${endpointId}/ip-claims`);
  expect(response.status(), "GET the claims of the Endpoint").toBe(200);
  return ((await response.json()) as {claims: PanelClaim[]}).claims;
}

test("Suspend on the Claims page suspends the claim of one account, the panel shows it, and the claim of the other account stays active", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const a = await userOnPanel(playwright, api);
  const b = await userOnPanel(playwright, api);
  try {
    const tag = Date.now().toString(36);
    const endpointA = await endpointOf(a.panel, `claim-a-${tag}`);
    const endpointB = await endpointOf(b.panel, `claim-b-${tag}`);
    const octet = 1 + Math.floor(Math.random() * 100);
    const claimA = claimOf(a.made.tenantId, endpointA, `198.51.100.${octet}/32`);
    const claimB = claimOf(b.made.tenantId, endpointB, `198.51.100.${octet + 100}/32`);
    expect((await claimsOnPanel(a.panel, endpointA)).find((c) => c.id === claimA)?.state).toBe("active");

    // The page is narrowed to A, so B's claim is not on it to be ticked by mistake.
    await page.goto(`/${lang}/claims?tenant=${a.made.tenantId}`);
    await expect(page.getByTestId(`claim-tenant-${claimA}`)).toBeVisible();
    await expect(page.getByTestId(`claim-tenant-${claimB}`)).toHaveCount(0);
    await page.getByTestId(`claim-select-${claimA}`).locator('[data-slot="checkbox-control"]').click();
    await page.getByTestId("claims-suspend").click();
    const dialog = dialogOf(page, P("claims.suspend.title"));
    await pickReason(page, lang, dialog, "abuse");
    await dialog.getByTestId("claims-suspend-confirm").click();
    await expect(page.getByTestId("suspend-result")).toBeVisible();

    expect((await claimsOnPanel(a.panel, endpointA)).find((c) => c.id === claimA)?.state, "the panel shows the claim as suspended").toBe("suspended");
    expect((await claimsOnPanel(b.panel, endpointB)).find((c) => c.id === claimB)?.state, "the claim of the other account is as it was").toBe("active");
    const suspended = await api.get(`/api/v1/ip-claims?view=suspended&tenant_id=${a.made.tenantId}`);
    expect(suspended.status()).toBe(200);
    expect(((await suspended.json()) as {items: {id: string}[]}).items.map((c) => c.id)).toEqual([claimA]);
    expect(await auditTargets(api, "claim.suspend")).toContain(`claim:${claimA}`);
    expect(await auditTargets(api, "claim.suspend")).not.toContain(`claim:${claimB}`);
  } finally {
    // A suspended claim cannot be deleted (migration 0010), and the rows belong to throw-away accounts of a stack that is taken down afterwards.
    await a.panel.dispose();
    await b.panel.dispose();
  }
});

test("a reply on the Feedback page reaches the account that wrote and no other", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const a = await userOnPanel(playwright, api);
  const b = await userOnPanel(playwright, api);
  try {
    const tag = Date.now().toString(36);
    const message = `E2E stack message ${tag}`;
    const sent = await a.panel.post("/api/v1/feedback", {data: {kind: "contact", body: message}});
    expect(sent.status(), "the message of A").toBe(201);
    const inbox = await api.get(`/api/v1/feedback?tenant_id=${a.made.tenantId}`);
    expect(inbox.status()).toBe(200);
    const item = ((await inbox.json()) as {items: {id: string; tenant_id: string; excerpt: string}[]}).items.find((f) => f.excerpt.includes(message));
    expect(item, "the message is in the inbox of the admin").toBeDefined();
    expect(item!.tenant_id).toBe(a.made.tenantId);

    await page.goto(`/${lang}/feedback?tenant=${a.made.tenantId}`);
    await page.getByTestId(`feedback-open-${item!.id}`).click();
    await expect(page.getByTestId("feedback-body")).toContainText(message);
    const reply = `E2E reply ${tag}: restart the router and tell us.`;
    await page.getByTestId("feedback-reply").fill(reply);
    await page.getByTestId("feedback-send").click();
    await expect(page.getByTestId("feedback-sent")).toBeVisible();

    const own = await a.panel.get("/api/v1/feedback");
    expect(own.status()).toBe(200);
    const row = ((await own.json()) as {items: {id: string; status: string; admin_reply?: string}[]}).items.find((f) => f.id === item!.id);
    expect(row?.status).toBe("replied");
    expect(row?.admin_reply).toBe(reply);
    // B never sees the message or the answer.
    const theirs = await b.panel.get("/api/v1/feedback");
    expect(theirs.status()).toBe(200);
    expect(JSON.stringify(await theirs.json())).not.toContain(tag);
    expect(await auditTargets(api, "feedback.reply")).toContain(`feedback:${item!.id}`);
  } finally {
    await a.panel.dispose();
    await b.panel.dispose();
  }
});

test("T-143: an admin lifts the lock of a profile without its password, the user's own edit works again, and the page of B has no such profile", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const a = await userOnPanel(playwright, api);
  const b = await userOnPanel(playwright, api);
  try {
    const created = await a.panel.post("/api/v1/profiles", {data: {name: `E2E lock ${Date.now().toString(36)}`, kind: "custom"}});
    expect(created.status()).toBe(201);
    const profileId = ((await created.json()) as {profile: {id: string}}).profile.id;
    // A lock outlives the session that made it, so it asks for a live reauth: the password opens the window (204) and the lock goes on.
    expect((await a.panel.post("/api/v1/auth/reauth", {data: {password: a.made.password}})).status()).toBe(204);
    expect((await a.panel.post(`/api/v1/profiles/${profileId}/lock`, {data: {password: "Lock-Orchid-2026"}})).status()).toBe(204);
    const refused = await a.panel.delete(`/api/v1/profiles/${profileId}`);
    expect(refused.ok(), "a locked profile is not deleted").toBe(false);
    expect(((await refused.json()) as {code?: string}).code).toBe("profile_locked");
    expect((await tenantOf(api, a.made.tenantId)).locked_profiles.map((p) => p.id)).toEqual([profileId]);
    expect((await tenantOf(api, b.made.tenantId)).locked_profiles).toEqual([]);

    await page.goto(`/${lang}/users/${a.made.tenantId}`);
    await page.getByRole("tab", {name: P("tenant.tabs.security")}).click();
    const row = page.getByTestId(`locked-${profileId}`);
    await expect(row).toBeVisible();
    await row.getByRole("button", {name: P("tenant.locked.unlock")}).click();
    const dialog = dialogOf(page, P("tenant.unlock.title"));
    await pickReason(page, lang, dialog, "user_request");
    await dialog.getByTestId("unlock-confirm").click();
    await expect(page.getByTestId(`locked-${profileId}`)).toHaveCount(0);

    expect((await tenantOf(api, a.made.tenantId)).locked_profiles).toEqual([]);
    expect(await auditTargets(api, "profile.unlock_admin")).toContain(`tenant:${a.made.tenantId}`);
    // The profile is still there and the user's own call goes through now. (Whether the node was told anything is a fact of the node, which this stack has none of.)
    const gone = await a.panel.delete(`/api/v1/profiles/${profileId}`);
    expect(gone.status(), "the unlocked profile is deleted by its owner").toBe(204);
  } finally {
    await a.panel.dispose();
    await b.panel.dispose();
  }
});

/** A record of internal/opsrec: what `ctrlz-admin ops-record` takes on standard input, as the host tool of the backups sends it. */
const runRecord = (kind: string, id: string, startedAt: Date, finishedAt: Date) =>
  ({v: 1, run: {id, kind, state: "ok", started_at: opsTime(startedAt), finished_at: opsTime(finishedAt), version: "e2e-1"}});

test("the Backup page shows the rows the host tool wrote, and says when a restore is open", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  await openAs(context, api);
  const now = Date.now();
  const ago = (ms: number) => new Date(now - ms);
  const minute = 60_000;
  const fingerprint = "0123456789abcdef0123456789abcdef";
  const status = (restoreOpen: boolean) => ({
    v: 1,
    status: {
      at: opsTime(ago(0)),
      initialised: true,
      window_from: opsTime(ago(48 * 60 * minute)),
      window_to: opsTime(ago(minute)),
      newest: {
        base: {at: opsTime(ago(60 * minute)), size: 4_000_000},
        wal: {at: opsTime(ago(minute)), size: 16_000},
        clickhouse: {at: opsTime(ago(90 * minute)), size: 2_000_000},
        secrets: {at: opsTime(ago(120 * minute)), size: 1_000},
      },
      waiting: 0,
      free_bytes: 50_000_000_000,
      total_bytes: 100_000_000_000,
      recipients: [fingerprint],
      recipient_hash: fingerprint,
      recipients_changed_at: opsTime(ago(72 * 60 * minute)),
      armed_at: opsTime(ago(72 * 60 * minute)),
      acked_at: opsTime(ago(2 * minute)),
      complete_set_at: opsTime(ago(60 * minute)),
      verify_at: opsTime(ago(30 * minute)),
      verify_ok: true,
      audit_ok: true,
      restore_open: restoreOpen,
    },
  });
  const rehearsalAt = ago(24 * 60 * minute);
  for (const [kind, id, hours] of [["base", "b0000000-0000-4000-8000-0000000000e1", 1], ["clickhouse", "b0000000-0000-4000-8000-0000000000e2", 2], ["secrets", "b0000000-0000-4000-8000-0000000000e3", 2]] as const) {
    runOpsRecord(runRecord(kind, id, ago(hours * 60 * minute + minute), ago(hours * 60 * minute)));
  }
  runOpsRecord(runRecord("rehearsal", "b0000000-0000-4000-8000-0000000000e4", ago(24 * 60 * minute + 5 * minute), rehearsalAt));
  runOpsRecord(status(false));

  const view = await api.get("/api/v1/ops/backup");
  expect(view.status()).toBe(200);
  const body = (await view.json()) as {state: string; objects: {kind: string}[]; recipients: string[]; rehearsal_at?: string; restore_open?: boolean};
  expect(body.state, "the rows were read").not.toMatch(/^(never_run|reading_failed)$/);
  expect(body.objects.map((o) => o.kind)).toEqual(["base", "wal", "clickhouse", "secrets"]);
  expect(body.recipients).toEqual([fingerprint]);
  expect(body.restore_open).toBe(false);
  // The newest good rehearsal run is the one the page names, to the second.
  expect(Date.parse(body.rehearsal_at ?? "")).toBe(Date.parse(opsTime(rehearsalAt)));

  await page.goto(`/${lang}/backup`);
  await expect(page.getByRole("heading", {level: 1, name: P("backup.title")})).toBeVisible();
  await expect(page.getByTestId("backup-page")).toHaveAttribute("data-state", body.state);
  for (const kind of ["base", "wal", "clickhouse", "secrets"]) await expect(page.getByTestId(`backup-object-${kind}`)).toBeVisible();
  await expect(page.getByTestId("backup-recipients").getByRole("listitem")).toHaveCount(1);
  await expect(page.getByTestId("backup-restore-open")).toHaveCount(0);

  // The host tool writes the status again with a restore open, and the page says so after a reload.
  runOpsRecord(status(true));
  await page.reload();
  await expect(page.getByTestId("backup-restore-open")).toBeVisible();
});

