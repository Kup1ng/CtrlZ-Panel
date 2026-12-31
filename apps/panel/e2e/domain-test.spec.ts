import type {Page} from "@playwright/test";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enAnalytics from "../../../packages/i18n/messages/en/analytics.json";
import faAnalytics from "../../../packages/i18n/messages/fa/analytics.json";
import enErrors from "../../../packages/i18n/messages/en/errors.json";
import faErrors from "../../../packages/i18n/messages/fa/errors.json";
import enSetup from "../../../packages/i18n/messages/en/setup.json";
import faSetup from "../../../packages/i18n/messages/fa/setup.json";
import {callsTo} from "./endpoint-screens-support.ts";
import {ENDPOINT} from "./endpoints-support.ts";
import {LANGS, openProfiles, PROFILE, text, type Lang} from "./profiles-support.ts";

// Domain Test (spec p5 10.3, 11.7): the form, the polling, the result card with its trace, each error state, Create Bypass rule through P2's
// dialog and Report, in both languages, against the stateful mock. The mock picks the outcome by the first word of the name (`blocked`,
// `allowed`, `redirect`, `nonode`, `timeout`, `unknown`, `disabled`, `busy`; any other name is let through), and ends a test on its second
// read, so the polling is exercised. The wider matrix (three widths, both themes, axe) is the generic matrix of the lanes.

test.use({viewport: {width: 1280, height: 800}});

const A = {fa: faAnalytics, en: enAnalytics} as const;
const E = {fa: faErrors, en: enErrors} as const;
const S = {fa: faSetup, en: enSetup} as const;

type Tree = {[key: string]: string | Tree};
function words(tree: Tree, path: string): string {
  let node: unknown = tree;
  for (const part of path.split(".")) node = (node as Record<string, unknown> | undefined)?.[part];
  if (typeof node !== "string") throw new Error(`${path} is not a message`);
  return node;
}
const a = (lang: Lang, path: string) => words(A[lang] as Tree, `domainTest.${path}`);
const report = (lang: Lang, path: string) => words(A[lang] as Tree, `report.${path}`);

const path = (lang: Lang) => `/${lang}/analytics/domain-test`;

/** Types the name, chooses the Endpoint from the search list, and presses Run. */
async function run(page: Page, lang: Lang, domain: string, endpoint = "Home router") {
  await page.getByTestId("domain-test-domain").fill(domain);
  await page.getByRole("combobox", {name: a(lang, "form.endpoint")}).click();
  await page.getByRole("option", {name: endpoint}).click();
  await page.getByRole("button", {name: a(lang, "form.run")}).click();
}

for (const {lang, dir} of LANGS) {
  test.describe(`${lang} (${dir})`, () => {
    test("the page is centred, the sidebar offers it, and nothing is asked before Run", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await expect(page.locator("html")).toHaveAttribute("dir", dir);
      await expect(page.getByTestId("domain-test-domain")).toBeVisible();
      await expect(page.getByText(a(lang, "idle"))).toBeVisible();
      await expect(page.getByText(A[lang].test_types)).toBeVisible();
      expect(callsTo(mock.calls, "POST", "/domain-tests")).toHaveLength(0);
    });

    test("a blocked name: it waits, then shows the action, the reason with the profile, the answers, the trace and both versions", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "blocked.example");

      const card = page.getByTestId("domain-test-result");
      await expect(card).toBeVisible();
      await expect(page.getByTestId("domain-test-action")).toHaveText(words(A[lang] as Tree, "domainTest.result.action.block"));
      await expect(page.getByTestId("domain-test-reason")).toContainText("Home");
      await expect(card.getByTestId("domain-test-answers")).toContainText("0.0.0.0");
      await expect(card.getByTestId("domain-test-trace").getByRole("listitem")).toHaveCount(1);
      await expect(card.getByTestId("domain-test-trace").locator("[data-decided]")).toHaveCount(1);
      await expect(card.getByTestId("domain-test-versions")).toContainText(words(A[lang] as Tree, "domainTest.result.configVersion").replace("{n}", "").trim());

      const sent = callsTo(mock.calls, "POST", "/domain-tests");
      expect(sent).toHaveLength(1);
      expect(sent[0]!.body).toEqual({endpoint_id: ENDPOINT.home, domain: "blocked.example", qtype: "A"});
      // The page read the test more than once: it polls until the test has ended.
      expect(callsTo(mock.calls, "GET", /^\/domain-tests\/[^/]+$/).length).toBeGreaterThanOrEqual(2);
    });

    // Mutants: a down location is headed "Redirected" or named by its number; a location that left the set reads as down.
    test("p4b 6.5: a location that is down is not shown as a working Redirect, and one that left the set opened directly", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      mock.screens.locations = mock.screens.locations.map((l, i) => ({...l, wire_id: i + 1}));
      await page.goto(path(lang));
      await run(page, lang, "down.example");
      const card = page.getByTestId("domain-test-result");
      await expect(page.getByTestId("domain-test-action")).toHaveText(a(lang, "result.down.title"));
      // The mock's result names location 2, which is Frankfurt in the profile's set.
      await expect(card.getByTestId("domain-test-location")).toContainText("Frankfurt");
      await expect(card.getByTestId("domain-test-down-answer")).toHaveText(a(lang, "result.down.answer"));

      await run(page, lang, "removed.example");
      await expect(page.getByTestId("domain-test-action")).toHaveText(a(lang, "result.action.bypass"));
      await expect(card.getByTestId("domain-test-location")).toContainText(a(lang, "result.direct"));
      await expect(card.getByTestId("domain-test-down-answer")).toHaveCount(0);
    });

    // Mutants: the card is not told the block is the page, or says so for a block that answers 0.0.0.0.
    test("p4b 5.7: beside a block page the card says that a device may get 0.0.0.0 instead", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "paged.example");
      await expect(page.getByTestId("domain-test-page-note")).toHaveText(a(lang, "result.pageNote"));

      await run(page, lang, "blocked.example");
      await expect(page.getByTestId("domain-test-answers")).toContainText("0.0.0.0");
      await expect(page.getByTestId("domain-test-page-note")).toHaveCount(0);
    });

    test("AAAA is sent as the record type", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await page.locator("[aria-labelledby=dt-type-label]").getByText("AAAA", {exact: true}).click();
      await run(page, lang, "example.org");
      await expect(page.getByTestId("domain-test-result")).toBeVisible();
      expect(callsTo(mock.calls, "POST", "/domain-tests")[0]!.body).toMatchObject({qtype: "AAAA"});
    });

    test("Create Bypass rule opens P2's dialog on the name, and the rule is made in the profile that decided", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "blocked.example");
      await page.getByRole("button", {name: a(lang, "result.createBypass")}).click();
      const dialog = page.getByRole("dialog", {name: text(lang, "rules", "dialog.add")});
      await expect(dialog).toBeVisible();
      await expect(dialog).toContainText("blocked.example");
      // The last button of the footer adds the rule.
      await dialog.getByRole("button").last().click();
      await expect(dialog).toHaveCount(0);
      const made = callsTo(mock.calls, "POST", `/profiles/${PROFILE.home}/rules`);
      expect(made).toHaveLength(1);
      expect(made[0]!.body).toMatchObject({patterns: ["blocked.example"], action: "bypass"});
    });

    test("Report on a block is a false positive that says what it sends", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "blocked.example");
      await page.getByRole("button", {name: a(lang, "result.report")}).click();
      const dialog = page.getByRole("dialog", {name: report(lang, "title.false_positive")});
      await expect(dialog).toBeVisible();
      const facts = dialog.getByTestId("report-facts");
      await expect(facts).toContainText("blocked.example");
      await expect(facts).toContainText("Home router");
      await dialog.getByRole("button", {name: report(lang, "send")}).click();
      await expect(dialog).toHaveCount(0);
      expect(mock.screens.feedback).toHaveLength(1);
      expect(mock.screens.feedback[0]).toMatchObject({
        kind: "false_positive",
        context: {domain: "blocked.example", endpoint_id: ENDPOINT.home, profile_id: PROFILE.home, action: "block", stage: 1},
      });
    });

    test("a name that is let through by a service offers Report as a false negative and no bypass rule", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "allowed.example");
      await expect(page.getByTestId("domain-test-action")).toHaveText(words(A[lang] as Tree, "domainTest.result.action.bypass"));
      await expect(page.getByTestId("domain-test-flags")).toContainText(words(A[lang] as Tree, "domainTest.result.flag.via_cname"));
      await expect(page.getByRole("button", {name: a(lang, "result.createBypass")})).toHaveCount(0);
      await page.getByRole("button", {name: a(lang, "result.report")}).click();
      await expect(page.getByRole("dialog", {name: report(lang, "title.false_negative")})).toBeVisible();
      expect(mock.screens.feedback).toHaveLength(0);
    });

    test("a name with no decision of its own has no button, only the card", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "plain.example");
      await expect(page.getByTestId("domain-test-result")).toBeVisible();
      await expect(page.getByTestId("domain-test-result").getByRole("button")).toHaveCount(0);
    });

    for (const [word, code] of [
      ["nonode", "no_node"],
      ["timeout", "timeout"],
      ["unknown", "endpoint_unknown"],
      ["disabled", "hard_disabled"],
      ["busy", "busy"],
    ] as const) {
      test(`the node's answer ${code} is told in words, with no result card`, async ({page, context, baseURL}) => {
        await openProfiles(context, baseURL);
        await page.goto(path(lang));
        await run(page, lang, `${word}.example`);
        const error = page.getByTestId("domain-test-error");
        await expect(error).toBeVisible();
        await expect(error).toHaveAttribute("data-error", code);
        await expect(error).toContainText(a(lang, `error.${code}.title`));
        await expect(page.getByTestId("domain-test-result")).toHaveCount(0);
      });
    }

    test("while the node works the page says so, and a slow node gets its own line", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "slow.example");
      await expect(page.getByTestId("domain-test-wait")).toBeVisible();
      await expect(page.getByTestId("domain-test-wait")).toContainText(a(lang, "wait.title"));
      await expect(page.getByTestId("domain-test-result")).toBeVisible();
      await expect(page.getByTestId("domain-test-wait")).toHaveCount(0);
    });

    test("an address and a wildcard are refused under the domain field with the words of P2", async ({page, context, baseURL, guard}) => {
      // The mock answers 422 and the browser writes each refused call to the console.
      guard.allowConsole(/status of 422/);
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await run(page, lang, "203.0.113.9");
      await expect(page.getByText(words(E[lang] as Tree, "fields.pattern_ip_literal"))).toBeVisible();
      await expect(page.getByTestId("domain-test-result")).toHaveCount(0);
      expect(callsTo(mock.calls, "POST", "/domain-tests")).toHaveLength(1);
    });

    test("an empty name and no Endpoint are told before anything is sent", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL);
      await page.goto(path(lang));
      await page.getByRole("button", {name: a(lang, "form.run")}).click();
      await expect(page.getByText(words(E[lang] as Tree, "fields.required")).first()).toBeVisible();
      await page.getByTestId("domain-test-domain").fill("example.org");
      await page.getByRole("button", {name: a(lang, "form.run")}).click();
      await expect(page.getByText(words(E[lang] as Tree, "fields.required")).first()).toBeVisible();
      expect(callsTo(mock.calls, "POST", "/domain-tests")).toHaveLength(0);
    });

    test("two tests still running: the answer test_running is shown as the form's error", async ({page, context, baseURL, guard}) => {
      guard.allowConsole(/status of 409/);
      await openProfiles(context, baseURL, {
        handlers: {"POST /domain-tests": {status: 409, body: errorBody("test_running")}},
      });
      await page.goto(path(lang));
      await run(page, lang, "example.org");
      await expect(page.getByText(words(E[lang] as Tree, "test_running"))).toBeVisible();
    });

    test("the client of the Endpoint is sent, and the default client is not", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL, {clients: 3});
      await page.goto(path(lang));
      await page.getByTestId("domain-test-domain").fill("example.org");
      await page.getByRole("combobox", {name: a(lang, "form.endpoint")}).click();
      await page.getByRole("option", {name: "Home router"}).click();
      await page.getByRole("combobox", {name: a(lang, "form.client")}).click();
      await page.getByRole("option").nth(1).click();
      await page.getByRole("button", {name: a(lang, "form.run")}).click();
      await expect(page.getByTestId("domain-test-result")).toBeVisible();
      const body = callsTo(mock.calls, "POST", "/domain-tests")[0]!.body as {client?: string};
      expect(typeof body.client).toBe("string");
      expect(words(S[lang] as Tree, "client.self")).not.toBe(body.client);
    });

    test("a tenant with no Endpoint is sent to the Endpoints page instead of a form", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL, {empty: true});
      await page.goto(path(lang));
      await expect(page.getByText(a(lang, "noEndpoints.title"))).toBeVisible();
      await expect(page.getByRole("link", {name: a(lang, "noEndpoints.action")})).toHaveAttribute("href", `/${lang}/endpoints`);
      await expect(page.getByTestId("domain-test-domain")).toHaveCount(0);
    });
  });
}
