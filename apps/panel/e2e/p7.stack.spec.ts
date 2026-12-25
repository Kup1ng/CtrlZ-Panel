import type {APIRequestContext} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {adminSession, createUser, opsTime, readSeed, signInMadeUser, type MadeUser, type Playwright} from "@ctrlz/ui/testing/stack.ts";

import enProfiles from "../../../packages/i18n/messages/en/profiles.json";

import {banners, bell, openBell} from "./notices-support.ts";

// Stack mode (spec 17.1, 17.7, p7-admin-ops 13.7), the panel side of the P7 pages against the real API behind Caddy at https://panel.localhost: an announcement the admin made reaches
// the bell and the banner inside its window and no other, a reply of the admin reaches the page of the person who wrote, and a write over a limit the admin set links to the plan.
//
// WRITTEN, NOT RUN (Plan.md D69): the Compose stack is not started on the build machine. ci-web.sh step 10f runs it (CTRLZ_WEB_STACK=1), after the seed of scripts/e2e-seed.mjs, and it
// skips itself unless E2E_MODE=stack.
//
//   E2E_MODE=stack E2E_SEED_FILE=<private dir>/seed.json pnpm exec playwright test e2e/p7.stack.spec.ts
//
// The seeded user is never touched: every case has its own user, made by the admin API and signed in through the browser context's own request client, so the page of the case is
// signed in as that user. The admin signs in by the API once for the file (one TOTP code, which waits for a step the file before it did not use), so a case sets a timeout with room
// for the wait. What the admin made for a case is cancelled in a `finally` block.

test.skip(process.env.E2E_MODE !== "stack", "needs the Compose stack and a seeded admin");

// The 422 of a write over a limit is the answer under test, and Chrome logs it. A 401 is the anonymous probe of a page before its first read.
test.beforeEach(({guard}) => guard.allowConsole(/status of (401|422)/));

const seed = readSeed();

let adminApi: APIRequestContext | undefined;
async function admin(playwright: Playwright): Promise<APIRequestContext> {
  adminApi ??= await adminSession(playwright, seed);
  return adminApi;
}
test.afterAll(async () => {
  await adminApi?.dispose();
});

const hour = 3_600_000;

/** An announcement for one account. The Persian title and text are the required ones; the English pair is what an English page shows (FE 8.8). */
function noticeFor(tenantId: string, tag: string, startsInMs: number, label: string) {
  const starts = Date.now() + startsInMs;
  return {
    audience: "tenant",
    tenant_id: tenantId,
    severity: "warning",
    banner: true,
    title: `اطلاعیه آزمایشی ${label}`,
    title_en: `Stack notice ${label} ${tag}`,
    body: "این یک پیام آزمایشی است.",
    body_en: `Body of ${label} ${tag}`,
    starts_at: opsTime(new Date(starts)),
    ends_at: opsTime(new Date(starts + hour)),
  };
}

test("an announcement is in the banner and the bell inside its window, not before it, not for another account, and not after its cancel", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  const made = await createUser(api);
  await signInMadeUser(context.request, made);
  const other = await createUser(api);
  const otherPanel = await playwright.request.newContext({baseURL: "https://panel.localhost", ignoreHTTPSErrors: true});
  const ids: string[] = [];
  try {
    await signInMadeUser(otherPanel, other);
    const tag = Date.now().toString(36);
    const open = await api.post("/api/v1/announcements", {data: noticeFor(made.tenantId, tag, 0, "open")});
    expect(open.status(), "the announcement inside its window").toBe(201);
    const opened = (await open.json()) as {id: string; state: string};
    ids.push(opened.id);
    expect(opened.state).toBe("live");
    // A second one that starts in two hours: the admin sees it as scheduled, and the account sees nothing of it yet.
    const later = await api.post("/api/v1/announcements", {data: noticeFor(made.tenantId, tag, 2 * hour, "later")});
    expect(later.status(), "the announcement before its window").toBe(201);
    const scheduled = (await later.json()) as {id: string; state: string};
    ids.push(scheduled.id);
    expect(scheduled.state).toBe("scheduled");

    await page.goto("/en/profiles");
    // The banner first: opening the bell can read the announcement, and a read one leaves the banner stack.
    await expect(banners(page).filter({hasText: `Stack notice open ${tag}`})).toBeVisible();
    await expect(banners(page).filter({hasText: `Body of open ${tag}`})).toBeVisible();
    await expect(banners(page).filter({hasText: `Stack notice later ${tag}`})).toHaveCount(0);
    await expect(banners(page).filter({hasText: `Stack notice open ${tag}`})).toHaveClass(/alert--warning/);
    await expect(bell(page)).toBeVisible();
    await openBell(page);
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText(`Stack notice open ${tag}`);
    await expect(dialog).not.toContainText(`Stack notice later ${tag}`);

    // The answer of the API is the same as the page: this account's list holds the open one only, and the other account's holds neither.
    const own = ((await (await context.request.get("/api/v1/announcements")).json()) as {items: {id: string}[]}).items.map((a) => a.id);
    expect(own).toContain(opened.id);
    expect(own).not.toContain(scheduled.id);
    const theirs = ((await (await otherPanel.get("/api/v1/announcements")).json()) as {items: {id: string}[]}).items.map((a) => a.id);
    expect(theirs).not.toContain(opened.id);
    expect(theirs).not.toContain(scheduled.id);

    // A cancel ends it at once: on a fresh load it is in neither place. Not a reload: the open bell is in the address, so a reload opens
    // the dialog again and the button behind it cannot be pressed.
    const cancelled = await api.post(`/api/v1/announcements/${opened.id}:cancel`);
    expect(cancelled.status()).toBe(200);
    await page.goto("/en/profiles");
    await expect(page.locator(".shell-page")).toBeVisible();
    await expect(banners(page).filter({hasText: `Stack notice open ${tag}`})).toHaveCount(0);
    await openBell(page);
    await expect(page.getByRole("dialog")).not.toContainText(`Stack notice open ${tag}`);
  } finally {
    // A cancel of one that is already cancelled is a refusal that does not matter here.
    for (const id of ids) await api.post(`/api/v1/announcements/${id}:cancel`);
    await otherPanel.dispose();
  }
});

test("a message sent on the Support page gets the admin's reply on the same page, as plain text", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  const made = await createUser(api);
  await signInMadeUser(context.request, made);
  const tag = Date.now().toString(36);
  const message = `Stack message ${tag}: the address looks wrong.`;

  await page.goto("/en/support");
  await page.getByTestId("support-new-contact").click();
  await page.getByTestId("feedback-body").fill(message);
  await page.getByRole("dialog").getByRole("button", {name: /^Send$/}).click();
  await expect(page.getByTestId("support-list").getByRole("listitem")).toHaveCount(1);
  const listed = ((await (await context.request.get("/api/v1/feedback")).json()) as {items: {id: string; status: string; body: string}[]}).items;
  expect(listed).toHaveLength(1);
  expect(listed[0]!.body).toBe(message);
  const id = listed[0]!.id;
  await expect(page.getByTestId(`support-item-${id}`)).toHaveAttribute("data-status", "new");

  // The admin's side: the item as the page of the inbox reads it, and the reply with the `updated_at` that read gave (a stale one is a conflict).
  const item = await api.get(`/api/v1/tenants/${made.tenantId}/feedback/${id}`);
  expect(item.status()).toBe(200);
  const reply = `Stack reply ${tag}: <b>restart</b> the router.`;
  const sent = await api.post(`/api/v1/tenants/${made.tenantId}/feedback/${id}:reply`, {data: {text: reply, updated_at: ((await item.json()) as {updated_at: string}).updated_at}});
  expect(sent.status(), "the reply is accepted").toBe(200);

  await page.reload();
  await expect(page.getByTestId(`support-item-${id}`)).toHaveAttribute("data-status", "replied");
  const shown = page.getByTestId(`support-reply-${id}`);
  await expect(shown).toContainText(`Stack reply ${tag}`);
  // The reply is text: the tag is shown as it was written and never made bold.
  await expect(shown).toContainText("<b>restart</b>");
  await expect(shown.locator("b")).toHaveCount(0);
});

const LIMITS = [
  "max_profiles",
  "max_endpoints",
  "max_clients_per_endpoint",
  "max_authorized_ips",
  "max_api_tokens",
  "max_rules_per_request",
  "max_rules_per_profile",
  "max_wildcards_per_profile",
  "max_realtime_sessions",
  "max_publishes_per_hour",
  "max_ip_claims",
  "max_log_rows_per_day",
] as const;

async function setOwnLimit(api: APIRequestContext, made: MadeUser, key: (typeof LIMITS)[number], value: number) {
  // The whole row of overrides: every limit follows the plan (null) except the one the case sets.
  const data: Record<string, unknown> = {reason: "test"};
  for (const limit of LIMITS) data[limit] = limit === key ? value : null;
  const response = await api.put(`/api/v1/tenants/${made.tenantId}/entitlements`, {data});
  expect(response.status(), "the admin sets the limit of one account").toBe(200);
}

test("a profile over the limit the admin set is refused with a notice that links to Plan and usage, where the limit is marked as the account's own", async ({page, context, playwright}) => {
  test.setTimeout(150_000);
  const api = await admin(playwright);
  const made = await createUser(api);
  await signInMadeUser(context.request, made);
  await setOwnLimit(api, made, "max_profiles", 0);

  const add = enProfiles.dialogs.add;
  await page.goto("/en/profiles?profileDialog=add");
  const dialog = page.getByRole("dialog", {name: add.title, exact: true});
  await dialog.getByRole("textbox", {name: add.name}).fill("E2E over the limit");
  await dialog.getByRole("button", {name: add.submit, exact: true}).click();
  // The answer is a 422 `exceeded` on the limit: the form keeps what was typed, and the notice names the limit and links to the plan.
  const link = page.getByTestId("capacity-plan-link");
  await expect(link).toBeVisible();
  await expect(dialog.getByRole("textbox", {name: add.name})).toHaveValue("E2E over the limit");
  await link.click();
  await page.waitForURL(/\/en\/preferences\/account#plan$/);
  await expect(page.getByTestId("plan-usage")).toBeVisible();
  // The limit is the account's own (the admin's override), not the plan's, and the page says so.
  await expect(page.getByTestId("plan-limit-max_profiles")).toHaveAttribute("data-custom", "true");
  await expect(page.getByTestId("plan-custom-max_profiles")).toBeVisible();
  expect(((await (await context.request.get("/api/v1/profiles")).json()) as {items: unknown[]}).items, "nothing was stored").toEqual([]);
});
