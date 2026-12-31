import {readFileSync} from "node:fs";

import type {Page} from "@playwright/test";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import data from "../../../packages/ui/src/docs/publicApi.generated.json";
import type {PublicApi} from "../../../packages/ui/src/docs/apiDocsModel.ts";
import {LANGS, openProfiles} from "./profiles-support.ts";
import {apiDocsPath, apiText, shellText, statusPath} from "./s8-support.ts";
import {analyticsHandlers, statusFixture} from "./statistics-support.ts";

// The API documentation (spec p3 6.5, 10; Plan T-320) and the Status page (spec p3 10; Plan T-125). The documentation is drawn from the generated
// reference with our own components, offline; the status page says whether the panel answers, in an icon and a word, and says "not reported" for
// what P4 and P5 have not given it yet.

test.beforeEach(({guard}) => guard.allowConsole(/status of (500|502|503)/));

const api = data as unknown as PublicApi;
const TAGS = [...new Set(api.operations.map((op) => op.tag))];

for (const {lang, dir} of LANGS) {
  test.describe(`API docs, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string, values?: Record<string, string | number>) => apiText(lang, path, values);
    const search = async (page: Page, query: string) => {
      const field = page.getByRole("searchbox", {name: shellText(lang, "header.search")}).first();
      if (!(await field.isVisible())) await page.getByRole("button", {name: shellText(lang, "header.search"), exact: true}).click();
      await field.fill(query);
    };

    test("T-320: the page lists every group of the document with its operations, and says how many", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      await expect(page.getByRole("heading", {level: 1, name: A("apiDocsPage.title")})).toBeVisible();
      await expect(page.getByTestId("docs-count")).toBeVisible();
      for (const tag of TAGS) await expect(page.getByRole("button", {name: new RegExp(`^${tag}\\b`)}).first()).toBeVisible();
      await expect(page.getByRole("region", {name: A("apiDocsPage.about")})).toContainText(api.title);
      await expect(page.getByRole("region", {name: A("apiDocsPage.about")})).toContainText("Authorization: Bearer ctz_YOUR_TOKEN");
    });

    test("T-320: an operation opens to its token, parameters, answers and an example request with a placeholder token and this page's address", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      const group = api.operations.find((op) => op.id === "getLimits")!;
      await page.getByRole("button", {name: new RegExp(`^${group.tag}\\b`)}).first().click();
      await page.getByRole("button", {name: /GET\s*\/account\/limits/}).click();
      const body = page.locator('[data-operation="getLimits"]');
      await expect(body).toBeVisible();
      await expect(body.getByRole("heading", {name: A("reference.responses")})).toBeVisible();
      // The operation has a curl example and, since p7 11.5, an example of its answer: the curl one is the block that holds the command.
      const example = body.getByTestId("copy-block").filter({hasText: "curl"});
      await expect(example).toContainText("Bearer $CTRLZ_TOKEN");
      await expect(example).toContainText(`${new URL(page.url()).origin}${api.server}/account/limits`);
      // The reference text is the document's own and is drawn left to right in both languages.
      await expect(body.locator('[lang="en"]').first()).toHaveAttribute("dir", "ltr");
    });

    // S8-r2-1: a copied example of an operation that needs Idempotency-Key must carry it, or the server refuses the request.
    test("T-320: the example of an operation with a required Idempotency-Key header carries that header", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      const op = api.operations.find((o) => o.method === "POST" && o.path === "/endpoints")!;
      await page.getByRole("button", {name: new RegExp(`^${op.tag}\\b`)}).first().click();
      await page.getByRole("button", {name: /POST\s*\/endpoints(?!\/)/}).first().click();
      const example = page.locator(`[data-operation="${op.id}"]`).getByTestId("copy-block").filter({hasText: "curl"});
      await expect(example).toContainText('-H "Idempotency-Key: $(uuidgen)"');
    });

    test("T-320: a body opens its schemas in place, and a request body names its fields with their types", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      const op = api.operations.find((o) => o.request?.ref && api.schemas[o.request.ref]?.fields?.some((f) => f.ref && api.schemas[f.ref]?.fields?.length))!;
      await page.getByRole("button", {name: new RegExp(`^${op.tag}\\b`)}).first().click();
      await page.getByRole("button", {name: new RegExp(`${op.method}\\s*${op.path.replace(/[{}]/g, ".")}`)}).first().click();
      const body = page.locator(`[data-operation="${op.id}"]`);
      await expect(body.getByRole("heading", {name: A("reference.request")})).toBeVisible();
      const nested = api.schemas[op.request!.ref!]!.fields!.find((f) => f.ref && api.schemas[f.ref]?.fields?.length)!;
      await body.locator(`[data-field="${nested.name}"]`).first().getByRole("button", {name: A("reference.showSchema", {name: nested.ref!})}).click();
      await expect(body.locator(`[data-field="${nested.name}"]`).first().getByRole("button", {name: A("reference.hideSchema", {name: nested.ref!})})).toBeVisible();
    });

    // p7 11.5 (T-457): the Persian text of an operation, the examples, the token section and the error table.
    test("T-457: the token section counts the operations of each group, and the error table lists the codes with their statuses", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      const tokens = page.getByTestId("api-token-scopes");
      await expect(tokens.getByRole("heading", {name: A("tokenScopes.title")})).toBeVisible();
      for (const tag of TAGS) {
        const row = tokens.locator(`[data-group="${tag}"]`);
        await expect(row).toContainText(String(api.operations.filter((op) => op.tag === tag).length));
      }
      await expect(tokens.locator('[data-group="total"]')).toContainText(String(api.operations.length));
      const errors = page.getByTestId("api-error-table");
      await expect(errors.locator("[data-code]")).toHaveCount(28);
      await expect(errors.locator('[data-code="profile_locked"]')).toContainText("423");
      await expect(errors.locator('[data-code="rate_limited"]')).toContainText("429");
      await expect(errors.locator("[data-field-code]")).toHaveCount(7);
    });

    test("T-457: an operation shows its Persian text only in the Persian interface, then its JSON examples", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      const op = api.operations.find((o) => o.id === "createEndpoints")!;
      await page.getByRole("button", {name: new RegExp(`^${op.tag}\\b`)}).first().click();
      await page.getByRole("button", {name: /POST\s*\/endpoints(?!\/)/}).first().click();
      const body = page.locator(`[data-operation="${op.id}"]`);
      await expect(body).toBeVisible();
      if (lang === "fa") {
        await expect(body.getByTestId("api-text-fa").locator('[lang="fa"]')).toHaveAttribute("dir", "rtl");
        await expect(body.getByTestId("api-text-fa")).toContainText("Idempotency-Key");
      } else {
        await expect(body.getByTestId("api-text-fa")).toHaveCount(0);
      }
      await expect(body.getByTestId("copy-block").filter({hasText: '"names"'}).first()).toContainText('"profile_id"');
      await expect(body.getByText(A("reference.exampleNote"))).toBeVisible();
    });

    test("T-457: an address with the id of an operation opens it, and the search finds it by a word of its Persian text", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(`${apiDocsPath(lang)}#getLimits`);
      await expect(page.locator('[data-operation="getLimits"]')).toBeVisible();
      if (lang === "fa") {
        await search(page, "سقف‌های فعال");
        await expect(page.getByRole("button", {name: /GET\s*\/account\/limits/})).toBeVisible();
      }
    });

    // P7D2-r1-1 and r1-2: the sections are drawn after the chunk resolves, so the page brings them into view itself; a broken fragment is no crash.
    for (const section of ["errors", "tokens"]) {
      test(`an address with #${section} brings that section into view, and a broken fragment opens the page`, async ({page, context, baseURL}) => {
        await openProfiles(context, baseURL);
        await page.goto(`${apiDocsPath(lang)}#${section}`);
        await expect(page.locator(`section#${section}`)).toBeInViewport();
        await page.goto(`${apiDocsPath(lang)}#%E0%A4%A`);
        await expect(page.getByTestId("api-error-table")).toBeVisible();
      });
    }

    test("T-320: the search narrows the operations by path and opens the groups that match", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      await search(page, "account/limits");
      const found = api.operations.filter((op) => `${op.method} ${op.path} ${op.id} ${op.summary} ${op.tag}`.toLowerCase().includes("account/limits")).length;
      await expect(page.getByTestId("docs-count")).toContainText(String(found));
      await expect(page.getByRole("button", {name: /GET\s*\/account\/limits/})).toBeVisible();
      await expect(page.getByRole("button", {name: /^endpoints\b/})).toHaveCount(0);
      await search(page, "zzz-no-such-operation");
      await expect(page.getByText(A("apiDocsPage.noMatch"))).toBeVisible();
    });

    test("T-320: the OpenAPI file can be saved, as the YAML a client generator reads, without a request to the API", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      await expect(page.getByTestId("docs-count")).toBeVisible();
      const before = mock.calls.length;
      // A lone action is a button of the header, not a menu of one item.
      await expect(page.getByRole("button", {name: shellText(lang, "header.more")})).toHaveCount(0);
      const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", {name: A("apiDocsPage.download")}).click()]);
      expect(download.suggestedFilename()).toBe("ctrlz-public-api.yaml");
      const saved = readFileSync((await download.path())!, "utf8");
      // T-457: the file a person gets starts with the document, with no note of the build above it.
      expect(saved).toMatch(/^openapi: 3\./);
      expect(saved).toContain("/endpoints:");
      expect(mock.calls.length).toBe(before);
    });

    test("T-320: the page asks the API for nothing of its own and has no address outside the panel", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(apiDocsPath(lang));
      await expect(page.getByTestId("docs-count")).toBeVisible();
      const ofItsOwn = () => mock.calls.filter((c) => !["/me", "/notifications", "/announcements", "/profiles", "/endpoints", "/unblock-requests", "/jobs/active"].some((p) => c.path.startsWith(p))).map((c) => `${c.method} ${c.path}`);
      // One call besides the shell's own lists, and not the page's: this account has no authenticator, so the shell's banner asks the public
      // configuration to know whether to offer one (p1-auth 12.5).
      await expect.poll(ofItsOwn).toEqual(["GET /auth/config"]);
      for (const href of await page.evaluate(() => [...document.querySelectorAll("[href]")].map((el) => el.getAttribute("href") ?? ""))) expect(href.startsWith("/") && !href.startsWith("//") || href.startsWith("#"), href).toBe(true);
    });
  });

  test.describe(`Status, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const A = (path: string, values?: Record<string, string | number>) => apiText(lang, path, values);

    test("T-125: an answering panel is Healthy in an icon and a word, and only what is measured is listed", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(statusPath(lang));
      await expect(page.getByRole("heading", {level: 1, name: A("statusPage.title")})).toBeVisible();
      await expect(page.getByRole("heading", {name: A("statusPage.summary.ok")})).toBeVisible();
      // S8-r2-3: the live region holds the level and not the time of the check, which changes every 30 seconds.
      const live = page.getByTestId("status-summary").getByRole("status");
      await expect(live).toHaveText(A("statusPage.summary.ok"));
      const panel = page.locator('[data-status-row="panel"]');
      await expect(panel.getByTestId("status-chip")).toContainText(A("statusPage.level.ok"));
      await expect(panel.getByTestId("status-chip").locator("svg")).toHaveCount(1);
      // No row that could only say "not reported": the DNS pair comes back when P4 has something to show. The analytics row is P5 8.9.
      await expect(page.locator("[data-status-row]")).toHaveCount(2);
      const analytics = page.locator('[data-status-row="analytics"]');
      await expect(analytics.getByTestId("status-chip")).toContainText(A("statusPage.rows.analytics.level.ok"));
      await expect(analytics.getByTestId("status-chip").locator("svg")).toHaveCount(1);
    });

    test("P5 8.9: a delayed ingest is Delayed with the time of the newest row, and a stopped one is Unavailable", async ({page, context, baseURL}) => {
      let state: "delayed" | "unavailable" = "delayed";
      const newest = Math.floor(Date.now() / 1000) - 1500;
      await openProfiles(context, baseURL, {handlers: {...analyticsHandlers(), "GET /analytics/status": () => ({body: statusFixture({state, newest_ts: newest})})}});
      await page.goto(statusPath(lang));
      const analytics = page.locator('[data-status-row="analytics"]');
      await expect(analytics.getByTestId("status-chip")).toContainText(A("statusPage.rows.analytics.level.degraded"));
      await expect(analytics).toContainText(A("statusPage.rows.analytics.text.degraded"));
      await expect(analytics).toContainText(A("statusPage.rows.analytics.newest", {when: ""}).trim());
      // The panel row is untouched by what the ingest says: the two are measured apart.
      await expect(page.locator('[data-status-row="panel"]').getByTestId("status-chip")).toContainText(A("statusPage.level.ok"));
      state = "unavailable";
      await page.getByRole("button", {name: A("statusPage.checkNow")}).click();
      await expect(analytics.getByTestId("status-chip")).toContainText(A("statusPage.rows.analytics.level.down"));
    });

    test("P5 8.9: a read of the ingest state that fails is Not reported, never Working", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL, {handlers: {"GET /analytics/status": {status: 500, body: {code: "internal", message: "x", request_id: "r-2"}}}});
      await page.goto(statusPath(lang));
      const analytics = page.locator('[data-status-row="analytics"]');
      await expect(analytics.getByTestId("status-chip")).toContainText(A("statusPage.rows.analytics.level.unknown"));
      await expect(analytics.getByTestId("status-chip")).not.toContainText(A("statusPage.rows.analytics.level.ok"));
    });

    // D1-r1-2: TanStack keeps the last good data when a later read fails, so a row driven by the data alone would stay green.
    test("P5 8.9: a read that succeeded and then fails turns the row to Not reported and hides the old time", async ({page, context, baseURL}) => {
      let failing = false;
      const newest = Math.floor(Date.now() / 1000) - 60;
      await openProfiles(context, baseURL, {
        handlers: {
          ...analyticsHandlers(),
          "GET /analytics/status": () => (failing ? {status: 500, body: {code: "internal", message: "x", request_id: "r-3"}} : {body: statusFixture({state: "ok", newest_ts: newest})}),
        },
      });
      await page.goto(statusPath(lang));
      const analytics = page.locator('[data-status-row="analytics"]');
      await expect(analytics.getByTestId("status-chip")).toContainText(A("statusPage.rows.analytics.level.ok"));
      await expect(analytics).toContainText(A("statusPage.rows.analytics.newest", {when: ""}).trim());
      failing = true;
      await page.getByRole("button", {name: A("statusPage.checkNow")}).click();
      await expect(analytics.getByTestId("status-chip")).toContainText(A("statusPage.rows.analytics.level.unknown"));
      await expect(analytics.getByTestId("status-chip")).not.toContainText(A("statusPage.rows.analytics.level.ok"));
      await expect(analytics).not.toContainText(A("statusPage.rows.analytics.newest", {when: ""}).trim());
    });

    test("T-125: the probe is the public config route, so the page does not keep the session alive by asking", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(statusPath(lang));
      await expect(page.getByRole("heading", {name: A("statusPage.summary.ok")})).toBeVisible();
      // Two askers of one route: the probe, which measures and so takes no cached answer, and the shell's banner for an account with no
      // authenticator (p1-auth 12.5), which keeps its own.
      await expect.poll(() => mock.count("GET /auth/config")).toBe(2);
      await page.getByRole("button", {name: A("statusPage.checkNow")}).click();
      // Only the probe asks again.
      await expect.poll(() => mock.count("GET /auth/config")).toBe(3);
    });

    test("T-125: a panel that cannot reach its API is Unreachable, and one that answers with an error is Troubled", async ({page, context, baseURL}) => {
      let status = 502;
      await openProfiles(context, baseURL, {handlers: {"GET /auth/config": () => ({status, body: {code: "internal", message: "x", request_id: "r-1"}})}});
      await page.goto(statusPath(lang));
      await expect(page.getByRole("heading", {name: A("statusPage.summary.down")})).toBeVisible();
      await expect(page.locator('[data-status-row="panel"]').getByTestId("status-chip")).toContainText(A("statusPage.level.down"));
      status = 500;
      await page.getByRole("button", {name: A("statusPage.checkNow")}).click();
      await expect(page.getByRole("heading", {name: A("statusPage.summary.degraded")})).toBeVisible();
    });
  });
}
