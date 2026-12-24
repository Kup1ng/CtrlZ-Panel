import {randomUUID} from "node:crypto";
import {readFileSync} from "node:fs";

import {request as playwrightRequest, type APIRequestContext, type BrowserContext, type Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {recordBearer, withoutSecrets} from "@ctrlz/ui/testing/stack.ts";

import enAccount from "../../../packages/i18n/messages/en/account.json";
import {apiText, tokensPath} from "./s8-support.ts";
import {setupText} from "./setup-support.ts";

// Stack mode (spec p3 11.6, 11.7; spec 17.1, 17.7), package S8 against the real API behind Caddy at https://panel.localhost: an API token is made in the
// page, shown once, used as a bearer against the public API (a read token reads and a write is refused), and ends with Delete; a share link made for an
// Endpoint opens in a fresh context with no cookie, which reads the Endpoint's setup and nothing else of the account.
//
// WRITTEN, NOT RUN (owner decision D69: no stack on the build machine). It follows the pattern of account.stack.spec.ts and skips itself unless
// E2E_MODE=stack. The share link needs the DNS zone and the node pair that the seed makes. Every test leaves the seeded user as it found it: a token,
// an Endpoint or a profile that a test made is removed in an `afterEach` hook, through the API and with a live reauth, after a failed step and after
// a timeout alike.
//
//   E2E_MODE=stack E2E_SEED_FILE=<private dir>/seed.json pnpm exec playwright test e2e/s8.stack.spec.ts

test.skip(process.env.E2E_MODE !== "stack", "needs the Compose stack and a seeded user");

// The real API answers 401 for the anonymous probe of a login page and for a token that was deleted, and 403 to the page's first try at making a token
// (step_up_required, which opens the dialog). Chrome logs each as "Failed to load resource": only these statuses are allowed.
test.beforeEach(({guard}) => guard.allowConsole(/status of (401|403)/));

type Seed = {user: {phone: string; password: string}};
const seed = ((): Seed => {
  const file = process.env.E2E_SEED_FILE;
  if (file) return JSON.parse(readFileSync(file, "utf8")) as Seed;
  return {user: {phone: process.env.E2E_PHONE ?? "", password: process.env.E2E_PASSWORD ?? ""}};
})();

const TOKEN_NAME = "S8 stack token";
const ENDPOINT_NAME = "S8 stack endpoint";
const dialog = (page: Page) => page.getByRole("dialog");

async function signIn(page: Page, lang: "fa" | "en") {
  await page.goto(`/${lang}/login`);
  const submit = page.locator('form button[type="submit"]');
  await expect(submit.first()).toBeEnabled();
  await page.locator('input[name="phone"]').fill(seed.user.phone);
  await page.locator('input[name="password"]').fill(seed.user.password);
  await submit.first().click();
  await page.waitForURL(`**/${lang}/profiles`);
}

/** A fresh session with a live reauth, through the API: what a cleanup needs, whatever state the page was left in. */
async function reauthed(context: BrowserContext) {
  await context.clearCookies();
  const request = context.request;
  expect((await request.post("/api/v1/auth/login/password", {data: {phone: seed.user.phone, password: seed.user.password}})).status(), "sign in for the cleanup").toBe(200);
  expect((await request.post("/api/v1/auth/reauth", {data: {password: seed.user.password}})).status(), "reauth").toBe(204);
  return request;
}

async function removeTokens(request: APIRequestContext) {
  const list = (await (await request.get("/api/v1/api-tokens")).json()) as {tokens: {id: string; name: string}[]};
  for (const token of list.tokens.filter((t) => t.name === TOKEN_NAME)) expect((await request.delete(`/api/v1/api-tokens/${token.id}`)).status(), "delete token").toBe(204);
}

const PROFILE_NAME = "S8 stack profile";

/** The seed makes no profile and an Endpoint needs one: it is made through the API and taken away after the Endpoint. */
async function removeProfiles(request: APIRequestContext) {
  const list = (await (await request.get("/api/v1/profiles")).json()) as {items: {id: string; name: string}[]};
  for (const p of list.items.filter((x) => x.name === PROFILE_NAME)) expect([204, 404], "delete profile").toContain((await request.delete(`/api/v1/profiles/${p.id}`)).status());
}

async function removeEndpoints(request: APIRequestContext) {
  const list = (await (await request.get(`/api/v1/endpoints?q=${encodeURIComponent(ENDPOINT_NAME)}`)).json()) as {items: {id: string; name: string}[]};
  for (const endpoint of list.items.filter((e) => e.name === ENDPOINT_NAME)) expect((await request.post(`/api/v1/endpoints/${endpoint.id}:delete`, {data: {}})).status(), "delete endpoint").toBe(204);
}

// Both tests share the hook: it looks for everything either of them makes. The Endpoint goes before the profile it uses.
test.afterEach(async ({context}) => {
  const request = await reauthed(context);
  await removeTokens(request);
  await removeEndpoints(request);
  await removeProfiles(request);
});

test.describe("API tokens and share links against the real API", () => {
  const lang = "en";
  const A = (path: string, values?: Record<string, string | number>) => apiText(lang, path, values);

  test("an API token: made once, used as a bearer, a write refused for a read token, and dead after Delete", async ({page, context, baseURL}) => {
    test.setTimeout(120_000);
    await signIn(page, lang);
    await page.goto(tokensPath(lang));
    await page.getByRole("button", {name: A("create.open")}).first().click();
    await dialog(page).getByRole("textbox", {name: A("dialog.name")}).fill(TOKEN_NAME);
    await dialog(page).getByRole("button", {name: A("create.submit")}).click();
    // Making a token is confirmed every time (D88 step-up), a fresh sign-in included: the second dialog asks for the password.
    const stepUp = page.getByRole("dialog", {name: enAccount.reauth.eachTime});
    await stepUp.locator('input[name="password"]').fill(seed.user.password);
    await stepUp.getByRole("button", {name: enAccount.reauth.confirm, exact: true}).click();
    const value = page.getByTestId("token-value");
    await expect(value).toBeVisible();
    const secret = /ctz_[A-Za-z0-9_-]{64}/.exec(await value.innerText())?.[0];
    expect(secret !== undefined, "the value is ctz_ and 64 characters (spec p3 6.2)").toBe(true);
    // For the log scan of step 10f1, before the value is first sent anywhere.
    recordBearer(secret!);
    await page.getByTestId("token-value-done").click();
    // Held as a boolean, so that a failure does not print the token.
    await expect.poll(async () => (await page.locator("body").innerText()).includes(secret!), {message: "the token is gone from the page"}).toBe(false);

    // The public API, with no cookie: the bearer is the only credential. A failed call would print it with the request's headers.
    await withoutSecrets([secret!], async () => {
      const api = await playwrightRequest.newContext({baseURL, ignoreHTTPSErrors: true, extraHTTPHeaders: {Authorization: `Bearer ${secret}`}});
      try {
        expect((await api.get("/api/v1/account/limits")).status(), "a read operation with a read token").toBe(200);
        const write = await api.post("/api/v1/endpoint-groups", {data: {name: "S8 refused"}});
        expect(write.status(), "a write operation with a read token").toBe(403);
        expect(((await write.json()) as {code: string}).code).toBe("token_read_only");
        const none = await api.get("/api/v1/me");
        expect(none.status(), "an operation that takes no token").toBe(403);
        expect(((await none.json()) as {code: string}).code).toBe("token_not_allowed");

        await page.getByRole("button", {name: A("row.delete", {name: TOKEN_NAME})}).click();
        await page.getByRole("alertdialog").getByRole("button", {name: A("delete.confirm")}).click();
        await expect(page.locator("li[data-token]").filter({hasText: TOKEN_NAME})).toHaveCount(0);
        const dead = await api.get("/api/v1/account/limits");
        expect(dead.status(), "a deleted token").toBe(401);
        expect(((await dead.json()) as {code: string}).code).toBe("token_invalid");
      } finally {
        await api.dispose();
      }
    });
  });

  test("a share link opens in a fresh context with no cookie and shows the Endpoint's setup and nothing else", async ({page, context, baseURL, guard}) => {
    test.setTimeout(120_000);
    await signIn(page, lang);
    const request = context.request;
    const madeProfile = await request.post("/api/v1/profiles", {data: {name: PROFILE_NAME, kind: "custom"}});
    expect(madeProfile.status(), "make the profile of the Endpoint").toBe(201);
    const profile = ((await madeProfile.json()) as {profile: {id: string}}).profile;
    const created = await request.post("/api/v1/endpoints", {headers: {"Idempotency-Key": randomUUID()}, data: {type: "windows", names: [ENDPOINT_NAME], profile_id: profile.id}});
    expect(created.status(), "make an Endpoint").toBe(201);
    const endpoint = ((await created.json()) as {endpoints: {id: string}[]}).endpoints[0]!;
    const share = await request.post(`/api/v1/endpoints/${endpoint.id}/share-links`, {data: {}});
    // 409 setup_unavailable here means the seed did not give the stack its DNS zone and node pair.
    expect(share.status(), "make a share link").toBe(201);
    const url = new URL(((await share.json()) as {url: string}).url);
    // Judged as a boolean: a failed match would print the link, which opens the Endpoint's setup to whoever reads it.
    expect(/^\/s\/[A-Za-z0-9_-]+$/.test(url.pathname), "the link is /s/<token>").toBe(true);
    const shareToken = url.pathname.slice("/s/".length);
    recordBearer(shareToken);

    // The token is part of the address from here on, and a failed step of this tab would print it.
    await withoutSecrets([shareToken], async () => {
      const visitor = await guard.newContext({baseURL, ignoreHTTPSErrors: true});
      const tab = await visitor.newPage();
      await tab.goto(`/${lang}${url.pathname}`);
      await expect(tab.getByRole("heading", {level: 1, name: ENDPOINT_NAME})).toBeVisible();
      await expect(tab.getByTestId("share-setup")).toBeVisible();
      // The link's value is in the address and in the one POST body, and the visitor has no cookie and asks for nothing of the account.
      expect(await visitor.cookies()).toEqual([]);
      const asked: string[] = [];
      tab.on("request", (r) => asked.push(`${r.method()} ${new URL(r.url()).pathname}`));
      await tab.getByRole("radio", {name: setupText(lang, "resolvers.title")}).click();
      await expect(tab.getByTestId("resolver-sections")).toBeVisible();
      expect(asked.filter((a) => a.includes("/api/v1/") && !a.includes("/public/"))).toEqual([]);

      // The same link again is a second use (spec 7.1, 7.2); revoking it is the owner's, and the page then says the same as for any dead link.
      const links = (await (await request.get(`/api/v1/endpoints/${endpoint.id}/share-links`)).json()) as {links: {id: string; uses: number}[]};
      expect(links.links[0]!.uses, "one use for the open").toBe(1);
      expect((await request.delete(`/api/v1/endpoints/${endpoint.id}/share-links/${links.links[0]!.id}`)).status()).toBe(204);
      // Every dead link is one 404 (spec 7.1), and the visitor's page asks once more when it is loaded again.
      guard.allowConsole(/status of 404/);
      await tab.reload();
      await expect(tab.getByRole("heading", {name: setupText(lang, "share.notFoundTitle")})).toBeVisible();
    });
  });
});
