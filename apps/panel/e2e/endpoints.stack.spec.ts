import {readFileSync} from "node:fs";

import type {BrowserContext, Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {STACK_DNS, STACK_ZONE} from "@ctrlz/ui/testing/stack.ts";

import enEndpoints from "../../../packages/i18n/messages/en/endpoints.json";
import enSetup from "../../../packages/i18n/messages/en/setup.json";

// Stack mode (spec p3 11.6, T-220 and T-239), the Endpoint screens against the real API behind Caddy at https://panel.localhost: create an Endpoint
// from the Add dialog, see its Resolvers dialog open by itself with the DNS addresses of the seed's pair and a host name in the seed's zone, and
// delete the Endpoint again. No node runs on the stack, so the addresses are read on the screen and never asked.
//
// WRITTEN, NOT RUN (Plan.md D69): the Compose stack is not started on the build machine. It runs with the rest of the stack specs
// (CTRLZ_WEB_STACK=1, after the seed of scripts/e2e-seed.mjs) and skips itself unless E2E_MODE=stack. The spec makes the one profile it needs by the API.
//
//   E2E_MODE=stack E2E_SEED_FILE=<private dir>/seed.json pnpm exec playwright test e2e/endpoints.stack.spec.ts
//
// The test leaves the seeded user as it found it: the Endpoint it makes and its profile are deleted in an `afterEach` hook by the API, which is the
// same call the Delete dialog makes. The hook runs after a failed step and after a timeout, where a `finally` block in the test would not.

test.skip(process.env.E2E_MODE !== "stack", "needs the Compose stack and a seeded user");

// The real API answers 401 where the mock fulfils quietly (the anonymous /me probe of the login page); only 401 is allowed.
test.beforeEach(({guard}) => guard.allowConsole(/status of 401/));

type Seed = {user: {phone: string; password: string}};
const seed = ((): Seed => {
  const file = process.env.E2E_SEED_FILE;
  if (file) return JSON.parse(readFileSync(file, "utf8")) as Seed;
  return {user: {phone: process.env.E2E_PHONE ?? "", password: process.env.E2E_PASSWORD ?? ""}};
})();

const t = enEndpoints.dialogs;
const NAME = "CTRLZ-STACK-ENDPOINT";

async function signIn(page: Page) {
  await page.goto("/en/login");
  const submit = page.locator('form button[type="submit"]');
  await expect(submit.first()).toBeEnabled();
  await page.locator('input[name="phone"]').fill(seed.user.phone);
  await page.locator('input[name="password"]').fill(seed.user.password);
  await submit.first().click();
  await page.waitForURL("**/en/profiles");
}

/** Deletes every Endpoint of this spec by the API, whatever state the page was left in. */
async function removeEndpoints(context: BrowserContext) {
  const list = await context.request.get(`/api/v1/endpoints?q=${encodeURIComponent(NAME)}`);
  if (list.status() !== 200) return;
  const body = (await list.json()) as {items: {id: string; name: string}[]};
  for (const e of body.items.filter((x) => x.name === NAME)) {
    expect([200, 204], "delete the Endpoint of the spec").toContain((await context.request.post(`/api/v1/endpoints/${e.id}:delete`, {data: {}})).status());
  }
}

const PROFILE = "CTRLZ-STACK-EP-PROFILE";

/** The Add dialog needs a profile and the seed makes none: one is made here through the API (the dialog picks the first profile by itself). */
async function makeProfile(context: BrowserContext) {
  const response = await context.request.post("/api/v1/profiles", {data: {name: PROFILE, kind: "custom"}});
  expect(response.status(), "create the profile the Endpoint needs").toBe(201);
}

/** Takes the profile of this spec away again, after its Endpoint, whatever state the page was left in. */
async function removeProfiles(context: BrowserContext) {
  const list = await context.request.get("/api/v1/profiles");
  if (list.status() !== 200) return;
  const body = (await list.json()) as {items: {id: string; name: string}[]};
  for (const p of body.items.filter((x) => x.name === PROFILE)) {
    expect([204, 404], "delete the profile of the spec").toContain((await context.request.delete(`/api/v1/profiles/${p.id}`)).status());
  }
}

// Endpoints first: a profile that an Endpoint uses cannot be deleted.
test.afterEach(async ({context}) => {
  await removeEndpoints(context);
  await removeProfiles(context);
});

test.describe("Endpoints against the real API", () => {
  test("T-220, T-239: Add makes an Endpoint, its Resolvers dialog opens by itself, and the Endpoint is in the list", async ({page, context}) => {
    test.setTimeout(120_000);
    await signIn(page);
    await makeProfile(context);
    await page.goto("/en/endpoints?deviceDialog=add");
    const add = page.getByRole("dialog", {name: t.add.title});
    await expect(add).toBeVisible();
    await add.getByRole("textbox", {name: t.fields.name}).fill(NAME);
    await add.getByRole("button", {name: t.add.submit, exact: true}).click();

    // The Add flow opens the first Endpoint's Resolvers dialog by itself (T-218, T-239).
    await expect(page).toHaveURL(/deviceDialog=resolvers&deviceId=[0-9a-f-]{36}/);
    const id = new URL(page.url()).searchParams.get("deviceId")!;
    const dialog = page.getByRole("dialog", {name: enSetup.resolvers.dialogTitle.replace("{name}", NAME)});
    await expect(dialog.getByTestId("resolver-sections")).toBeVisible();
    // Each value is read in its own row: the bootstrap rows hold the same two addresses. The DoH URL carries a token, so no assertion reads it.
    const copyRow = (label: string) => dialog.locator(".tech-copy-row").filter({hasText: label});
    await expect(copyRow(enSetup.resolvers.legacy.dns1)).toContainText(STACK_DNS[0]);
    await expect(copyRow(enSetup.resolvers.legacy.dns2)).toContainText(STACK_DNS[1]);
    await expect(copyRow(enSetup.resolvers.rows.dot)).toContainText(`.${STACK_ZONE}`);
    // The dialog shows what the API says. Only the fields with no token are compared, so that a failure prints none.
    const view = (await (await context.request.get(`/api/v1/endpoints/${id}/resolvers`)).json()) as {ready: boolean; resolver_id: string; host?: string; legacy?: {dns1: string; dns2: string}};
    expect({ready: view.ready, host: view.host, legacy: view.legacy}).toEqual({ready: true, host: `${view.resolver_id}.${STACK_ZONE}`, legacy: {dns1: STACK_DNS[0], dns2: STACK_DNS[1]}});

    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await page.goto("/en/endpoints");
    await expect(page.getByRole("listitem").filter({has: page.getByRole("link", {name: NAME, exact: true})})).toBeVisible();
  });
});
