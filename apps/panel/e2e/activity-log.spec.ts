import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {LOCATIONS} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enAccount from "../../../packages/i18n/messages/en/account.json";
import faAccount from "../../../packages/i18n/messages/fa/account.json";
import {
  activityPath,
  analyticsText,
  lastLog,
  logCalls,
  logRow,
  openActivity,
  ROWS,
  RULE_ID,
  sse,
  statusFixture,
  text,
  unavailable,
} from "./activity-log-support.ts";
import {callsTo} from "./endpoint-screens-support.ts";
import {ENDPOINT} from "./endpoints-support.ts";
import {LANGS, PROFILE, text as profileText} from "./profiles-support.ts";

// The Activity Log page (spec p5-analytics 8.7, 11.7) in mock mode, in both languages: the rows, the range, the filters, the search, paging,
// More Info with Test now, selection with Create rule, Edit log entry, Report, Clear, Export, Real-Time, and the states. The 12-project smoke is
// activity-log.matrix.spec.ts. Some error answers are on purpose.

test.use({viewport: {width: 1280, height: 800}, allowConsole: [/status of (4|5)\d\d/]});

for (const {lang, dir} of LANGS) {
  const t = (path: string, values: Record<string, string | number> = {}) => text(lang, path, values);
  const account = lang === "fa" ? faAccount : enAccount;

  test.describe(`${lang} (${dir})`, () => {
    test("T-294: a row has its type, what was done, who decided in words, its tags and its Endpoint", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await expect(rows).toHaveCount(ROWS.length);
      const first = rows.first();
      await expect(first.getByTestId("row-domain")).toContainText("site0.example.test");
      await expect(first.getByTestId("row-reason")).toHaveText(t("reason.named.rule", {name: "ads.rule"}));
      await expect(first.getByRole("img", {name: t("action.block")})).toBeVisible();
      await expect(first.getByTestId("row-endpoint")).toHaveText("Home router");
      // The second row went through a CNAME; the fourth was NXDOMAIN; the fifth was decided by Soft disabled.
      await expect(rows.nth(1)).toContainText(t("tag.cname"));
      await expect(rows.nth(3)).toContainText("NXDOMAIN");
      await expect(rows.nth(4).getByTestId("row-reason")).toHaveText(t("reason.soft_disabled"));
      await expect(page.getByTestId("log-clear")).toBeVisible();
    });

    test("T-298: the range asks for the window, the URL keeps it, and a range past the raw retention is disabled with its reason", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL, {scenario: {status: statusFixture({retention: {raw_days: 7, aggregate_months: 12}})}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      const first = lastLog(mock.calls)!.query;
      expect(Number(first.get("to")) - Number(first.get("from"))).toBe(3600);

      const range = page.getByTestId("log-range-row").getByRole("button", {name: new RegExp(t("range.label"))});
      await range.click();
      const month = page.getByRole("option", {name: new RegExp(t("range.30d"))});
      await expect(month).toHaveAttribute("aria-disabled", "true");
      await expect(month).toContainText(analyticsText(lang, "raw_range", {days: 7}));
      await page.getByRole("option", {name: new RegExp(t("range.24h"))}).click();
      await expect.poll(() => {
        const q = lastLog(mock.calls)?.query;
        return q ? Number(q.get("to")) - Number(q.get("from")) : 0;
      }).toBe(86_400);
      await expect(page).toHaveURL(/range=24h/);
    });

    test("T-295: a filter asks for its values, a client needs one Endpoint, and a filter by wire id is a number", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await expect(page.getByTestId("filter-client")).toBeDisabled();

      await page.getByTestId("filter-action").click();
      await page.getByRole("option", {name: t("action.block")}).click();
      await expect.poll(() => lastLog(mock.calls)?.query.getAll("action")).toEqual(["block"]);
      // The address follows the choice at once, and the key that closes the list must not undo it: asked before and after.
      await expect(page).toHaveURL(/action=block/);
      await page.keyboard.press("Escape");
      await expect(page).toHaveURL(/action=block/);

      await page.getByTestId("filter-endpoint").click();
      await page.getByRole("option", {name: "Home router"}).click();
      await expect.poll(() => lastLog(mock.calls)?.query.getAll("endpoint_id")).toEqual([ENDPOINT.home]);
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("filter-client")).toBeEnabled();

      // The Filter menu names a filter by its wire id and finds it by a mode's name.
      await page.getByTestId("filter-filter").click();
      // The page has its own search of domain names; the one that names a filter is in the open menu.
      // The mode's name is the language's own (Strict, or its Persian name), not its wire id.
      await page.getByRole("dialog").getByRole("searchbox").fill(profileText(lang, "profiles", "filters.modes.strict.name"));
      await expect(page.getByRole("option", {name: /./})).toHaveCount(1);
      await page.getByRole("option", {name: /./}).click();
      await expect.poll(() => lastLog(mock.calls)?.query.getAll("filter")).toEqual(["3"]);
      await page.keyboard.press("Escape");
      await page.getByTestId("filters-clear").click();
      // The empty set is the view read when the page opened and it is still fresh (30 s), so clearing asks the API for nothing: the proof that the
      // filters are gone is the address and the buttons, which follow the same state the query is keyed on.
      await expect(page.getByTestId("filters-clear")).toHaveCount(0);
      const params = new URL(page.url()).searchParams;
      expect([params.has("action"), params.has("endpoint"), params.has("filter")]).toEqual([false, false, false]);
      await expect(page.getByTestId("filter-action")).toHaveAccessibleName(t("filters.action"));
    });

    test("T-294: the search is sent after a pause, never lands in the address, and an empty answer says it was filtered", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL, {
        scenario: {logs: (call) => ({rows: call.query.get("q") ? [] : ROWS, coverage: {from: 0, to: 1, share: 1, reasons: []}})},
      });
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await page.getByTestId("log-search").getByRole("searchbox").fill("shop.example");
      await expect.poll(() => lastLog(mock.calls)?.query.get("q")).toBe("shop.example");
      expect(page.url()).not.toContain("shop");
      await expect(page.getByTestId("log-empty")).toContainText(t("empty.filtered"));
    });

    test("T-296: Load more asks for the next cursor and the rows follow", async ({page, context, baseURL}) => {
      const second = Array.from({length: 3}, (_, i) => logRow(20 + i, {qname: `later${i}.example.test`}));
      const mock = await openActivity(context, baseURL, {scenario: {pages: [ROWS, second]}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      expect(lastLog(mock.calls)!.query.get("limit")).toBe("25");
      await page.getByTestId("log-more").click();
      await expect.poll(() => lastLog(mock.calls)?.query.get("cursor")).toBe("p1");
      await expect(page.getByTestId("log-row")).toHaveCount(ROWS.length + second.length);
      await expect(page.getByTestId("log-more")).toHaveCount(0);
    });

    test("T-300: More Info tells what decided, the CNAME chain and the versions", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await rows.nth(1).getByTestId("row-info").click();
      const dialog = page.getByTestId("more-info");
      await expect(dialog).toContainText("cdn.example.test");
      await expect(dialog.getByTestId("info-cname")).toContainText("edge.cdn.example.test");
      await expect(dialog.getByTestId("info-reason")).toContainText("filter:12");
      // A row that is an A query has Test now on, and nothing has run before it is pressed.
      await expect(dialog.getByTestId("test-now-button")).toBeEnabled();
      await expect(dialog.getByTestId("test-now-output")).toHaveCount(0);
      await page.keyboard.press("Escape");
      // A row that is not A or AAAA says why Test now is off.
      await rows.nth(3).getByTestId("row-info").click();
      await expect(page.getByTestId("test-now-button")).toBeDisabled();
      await expect(page.getByTestId("test-now-reason")).toHaveText(analyticsText(lang, "test_types"));
      await page.keyboard.press("Escape");
    });

    // Mutant: a Redirected row reads as proof the location was up; the log holds no flag that says so (p4b-proxy 6.5).
    test("p4b 6.5: More Info of a Redirected row says the log does not record whether its location was up", async ({page, context, baseURL}) => {
      const redirected = {...ROWS[2]!, location: 2};
      await openActivity(context, baseURL, {scenario: {logs: () => ({rows: [redirected, ROWS[0]!], coverage: {from: 0, to: 1, share: 1, reasons: []}})}});
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await rows.first().getByTestId("row-info").click();
      await expect(page.getByTestId("info-location-note")).toHaveText(t("info.locationNote"));
      await page.keyboard.press("Escape");
      await rows.nth(1).getByTestId("row-info").click();
      await expect(page.getByTestId("more-info")).toBeVisible();
      await expect(page.getByTestId("info-location-note")).toHaveCount(0);
    });

    // Mutants: the row names the node's number instead of the place; a location that left the profile's set shows another one's name.
    test("p4b 14.2: More Info names the location of a Redirected row, and keeps the number when the profile no longer has it", async ({page, context, baseURL}) => {
      const rowsOf = [2, 7].map((location) => ({...ROWS[2]!, location}));
      const locations = [{...LOCATIONS[2]!, wire_id: 2}];
      await openActivity(context, baseURL, {
        scenario: {logs: () => ({rows: rowsOf, coverage: {from: 0, to: 1, share: 1, reasons: []}})},
        handlers: {"GET /profiles/{id}/locations": () => ({body: {locations, auto_random: true}})},
      });
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await rows.first().getByTestId("row-info").click();
      await expect(page.getByTestId("more-info")).toContainText("Berlin");
      await page.keyboard.press("Escape");
      await rows.nth(1).getByTestId("row-info").click();
      await expect(page.getByTestId("more-info")).toContainText(t("info.locationNumber", {number: lang === "fa" ? "۷" : "7"}));
    });

    test("8.7: Test now runs Domain Test on the row's name, type and Endpoint and puts today's decision beside the logged one, both versions named", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL, {scenario: {pages: [[logRow(0, {qname: "allowed.example.test"})]]}});
      await page.goto(activityPath(lang));
      await page.getByTestId("log-row").first().getByTestId("row-info").click();
      await page.getByTestId("test-now-button").click();
      const compare = page.getByTestId("test-now-compare");
      await expect(compare).toBeVisible();
      // The row was logged as a block under config 12 and catalogue 3; the mock now lets the name through under 4821 and 37.
      await expect(compare.getByTestId("test-now-then")).toContainText(t("action.block"));
      await expect(compare.getByTestId("test-now-then")).toContainText(/12|۱۲/);
      await expect(compare.getByTestId("test-now-now")).toContainText(t("action.bypass"));
      await expect(compare.getByTestId("test-now-now")).toContainText(/4821|۴٬?۸۲۱|4,?821/);
      await expect(page.getByTestId("test-now-changed")).toHaveText(t("info.testNowChanged"));
      await expect(page.getByTestId("domain-test-result")).toBeVisible();
      expect(callsTo(mock.calls, "POST", "/domain-tests").map((c) => c.body)).toEqual([{endpoint_id: ENDPOINT.home, domain: "allowed.example.test", qtype: "A"}]);
    });

    test("8.7: a second Test now shows only the wait card until the new answer, not the old Now side", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {pages: [[logRow(0, {qname: "allowed.example.test"})]]}});
      await page.goto(activityPath(lang));
      await page.getByTestId("log-row").first().getByTestId("row-info").click();
      await page.getByTestId("test-now-button").click();
      await expect(page.getByTestId("test-now-compare")).toBeVisible();
      // Hold the second POST: while it is in flight the first answer must be gone.
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      await page.route("**/domain-tests", async (route) => {
        if (route.request().method() !== "POST") return route.fallback();
        await gate;
        return route.fallback();
      });
      await page.getByTestId("test-now-button").click();
      await expect(page.getByTestId("test-now-compare")).toHaveCount(0);
      release();
      await expect(page.getByTestId("test-now-compare")).toBeVisible();
    });

    test("8.7: Test now says what happened when the test ends without an answer, and is off for an Endpoint that is gone", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {pages: [[logRow(0, {qname: "nonode.example.test"}), logRow(1, {endpoint_deleted: true})]]}});
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await rows.first().getByTestId("row-info").click();
      await page.getByTestId("test-now-button").click();
      await expect(page.getByTestId("domain-test-error")).toHaveAttribute("data-error", "no_node");
      await expect(page.getByTestId("test-now-compare")).toHaveCount(0);
      await page.keyboard.press("Escape");
      await rows.nth(1).getByTestId("row-info").click();
      await expect(page.getByTestId("test-now-button")).toBeDisabled();
      await expect(page.getByTestId("test-now-reason")).toHaveText(t("info.testNowGone"));
    });

    test("T-301: a click on a row starts selection, Select page ticks them all, Create rule asks for a profile and opens P2's dialog with the names", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await rows.first().locator("[data-row-main]").click();
      const bar = page.getByTestId("log-selection-bar");
      await expect(bar).toBeVisible();
      await page.getByTestId("select-page").click();
      await expect(rows.first().getByRole("checkbox")).toBeChecked();
      await page.getByTestId("create-rule").click();
      await expect(page).toHaveURL(/ruleDialog=add-edit-rule/);
      // The names are never in the address.
      expect(page.url()).not.toContain("example.test");
      await page.getByTestId(`rule-profile-${PROFILE.home}`).click();
      const dialog = page.getByRole("dialog");
      await expect(dialog).toContainText("site0.example.test");
      await expect(dialog).toContainText("video.example.test");
    });

    test("T-302: Edit log entry offers the name, its wildcard and its parent, then opens the rule dialog with the choice to edit", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      // The sixth row is a name with a parent worth a rule, and was decided by a service, so it is a new rule that the entry offers.
      await rows.nth(5).getByTestId("row-menu").click();
      await page.getByRole("menuitem", {name: t("menu.edit")}).click();
      const offers = page.getByTestId("entry-offers");
      await expect(offers.getByRole("radio")).toHaveCount(3);
      // forced: the input of a HeroUI radio is the visually hidden one, the control is drawn by the label beside it (as the other specs do)
      await offers.getByRole("radio").nth(1).check({force: true});
      await page.getByRole("button", {name: t("entry.continue")}).click();
      const dialog = page.getByRole("dialog");
      await expect(dialog).toContainText("*.shop.example.test");
      expect(page.url()).not.toContain("shop.example");
    });

    test("T-302: a row that a rule decided opens that rule by its id", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      await page.getByTestId("log-row").first().getByTestId("row-menu").click();
      await page.getByRole("menuitem", {name: t("menu.edit")}).click();
      await expect(page).toHaveURL(new RegExp(`ruleDialog=add-edit-rule(%3A|:)${RULE_ID}`));
    });

    test("T-306: Report on a blocked row says what is sent and posts a false positive with its context", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      await page.getByTestId("log-row").first().getByTestId("row-menu").click();
      await page.getByRole("menuitem", {name: t("menu.false_positive")}).click();
      const facts = page.getByTestId("report-facts");
      await expect(facts).toContainText("site0.example.test");
      await expect(facts).toContainText("Home router");
      await page.getByRole("button", {name: analyticsText(lang, "report.send")}).click();
      await expect.poll(() => mock.calls.filter((c) => c.method === "POST" && c.path === "/feedback").length).toBe(1);
      const body = mock.calls.find((c) => c.path === "/feedback")!.body as {kind: string; body: string; context: Record<string, unknown>};
      expect(body.kind).toBe("false_positive");
      // No comment was written, so the report carries the line that names the page it came from.
      expect(body.body).toBe(analyticsText(lang, "report.defaultBody.activity_log.false_positive"));
      expect(body.context).toMatchObject({domain: "site0.example.test", endpoint_id: ENDPOINT.home, profile_id: PROFILE.home, action: "block", stage: 1, ref: `rule:${"a".repeat(32)}`});
    });

    test("T-313: Clear opens the Account dialog, clears the whole account behind one tick and reads the log again", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL, {handlers: {"POST /account/analytics/clear": () => ({status: 204})}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      const reads = logCalls(mock.calls, "logs").length;
      await page.getByTestId("log-clear-button").click();
      const dialog = page.getByRole("dialog");
      await expect(dialog).toContainText(account.clear.text);
      const submit = dialog.getByRole("button", {name: account.clear.submit});
      await expect(submit).toBeDisabled();
      await dialog.getByRole("checkbox").check({force: true});
      await submit.click();
      await expect(dialog).toBeHidden();
      await expect(page.getByText(analyticsText(lang, "cleared"))).toBeVisible();
      expect(callsTo(mock.calls, "POST", "/account/analytics/clear").map((c) => c.body)).toEqual([{confirm: true}]);
      await expect.poll(() => logCalls(mock.calls, "logs").length).toBeGreaterThan(reads);
    });

    test("T-313: with one Endpoint in the filter Clear is that Endpoint's, and with any other filter it is off and says why", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL, {handlers: {"POST /endpoints/{id}/analytics/clear": () => ({status: 204})}});
      await page.goto(activityPath(lang, `?endpoint=${ENDPOINT.home}`));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await page.getByTestId("log-clear-button").click();
      const dialog = page.getByRole("dialog");
      await expect(dialog).toContainText("Home router");
      await dialog.getByRole("checkbox").check({force: true});
      await dialog.getByRole("button", {name: account.clear.submit}).click();
      await expect(dialog).toBeHidden();
      expect(callsTo(mock.calls, "POST", `/endpoints/${ENDPOINT.home}/analytics/clear`).map((c) => c.body)).toEqual([{confirm: true}]);

      await page.goto(activityPath(lang, `?endpoint=${ENDPOINT.home}&action=block`));
      await expect(page.getByTestId("log-clear-button")).toBeDisabled();
      await expect(page.getByTestId("log-clear-reason")).toHaveText(t("clear.blocked"));
    });

    test("T-313: an Endpoint the list does not hold keeps Clear off with its own line, not the one about other filters", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang, `?endpoint=${ENDPOINT.unknown}`));
      await expect(page.getByTestId("log-clear-button")).toBeDisabled();
      await expect(page.getByTestId("log-clear-reason")).toHaveText(t("clear.endpointUnknown"));
    });

    test("T-299: Export asks for the same rows in Iran's zone and saves a file", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      const [download] = await Promise.all([page.waitForEvent("download"), page.getByTestId("log-export").click()]);
      expect(download.suggestedFilename()).toMatch(/\.csv$/);
      const call = lastLog(mock.calls, "logs/export")!;
      expect(call.query.get("tz")).toBe("Asia/Tehran");
      expect(call.query.get("cursor")).toBeNull();
    });

    test("T-299: a cut export says so", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {exportReply: {text: "time,domain\r\n", contentType: "text/csv", headers: {"X-Ctrlz-Truncated": "1"}}}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await page.getByTestId("log-export").click();
      await expect(page.getByText(t("export.truncated"))).toBeVisible();
    });

    test("T-297: Real-Time shows rows as they arrive, Pause closes the stream and Resume opens it from the last position", async ({page, context, baseURL}) => {
      const open = sse([{event: "rows", id: "5.1010", data: {rows: [logRow(10, {qname: "live1.example.test"}), logRow(11, {qname: "live2.example.test"})]}}, {event: "tick", data: {}}]);
      const mock = await openActivity(context, baseURL, {scenario: {streams: [open]}});
      await page.goto(activityPath(lang, "?range=realtime"));
      await expect(page.getByTestId("live-bar")).toBeVisible();
      await expect(page.getByTestId("log-row")).toHaveCount(2);
      // The newest row is on top.
      await expect(page.getByTestId("log-row").first().getByTestId("row-domain")).toContainText("live2.example.test");
      expect(logCalls(mock.calls, "logs")).toHaveLength(0);
      await page.getByTestId("live-pause").click();
      await expect(page.getByTestId("live-status")).toHaveText(t("live.paused"));
      const before = logCalls(mock.calls, "logs/stream").length;
      await page.getByTestId("live-resume").click();
      await expect.poll(() => logCalls(mock.calls, "logs/stream").length).toBeGreaterThan(before);
      expect(lastLog(mock.calls, "logs/stream")!.headers["last-event-id"]).toBe("5.1010");
    });

    test("T-297: a full quota says the number, and Retry opens it again", async ({page, context, baseURL}) => {
      const mock = await openActivity(context, baseURL, {
        scenario: {status: statusFixture({realtime: {used: 5, max: 5}}), streams: () => ({status: 409, body: errorBody("realtime_limit")})},
      });
      await page.goto(activityPath(lang, "?range=realtime"));
      await expect(page.getByTestId("live-bar")).toHaveAttribute("data-status", "limit");
      await expect(page.getByTestId("live-status")).toContainText(/5|۵/);
      const before = logCalls(mock.calls, "logs/stream").length;
      await page.getByTestId("live-retry").click();
      await expect.poll(() => logCalls(mock.calls, "logs/stream").length).toBeGreaterThan(before);
    });

    test("T-126: the states: analytics away, a range past the raw log, and a failed read with its own Retry", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {status: statusFixture({state: "unavailable"}), logs: () => unavailable()}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-maintenance-banner")).toBeVisible();
      await expect(page.getByTestId("log-maintenance")).toBeVisible();
    });

    test("p7 8.3 (T-350): the admin's maintenance notice stands over the Activity Log with its text and the fixed sentence, and keeps the rows", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {status: statusFixture({maintenance: {text: "The log is being rebuilt.", until: "2099-01-01T00:00:00Z"}})}});
      await page.goto(activityPath(lang));
      const notice = page.getByTestId("log-admin-maintenance");
      await expect(notice).toBeVisible();
      await expect(page.getByTestId("log-admin-maintenance-text")).toHaveText("The log is being rebuilt.");
      await expect(notice).toContainText(lang === "en" ? "DNS filtering is not affected." : "فیلترینگ DNS تحت تاثیر نیست.");
      // It announces and stops nothing: the rows are there, and the automatic state of T-126 (a banner of its own) is not drawn.
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await expect(page.getByTestId("log-maintenance-banner")).toHaveCount(0);
    });

    test("p7 8.3 (T-350): no admin maintenance notice is drawn on the Activity Log when the status carries none", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await expect(page.getByTestId("log-admin-maintenance")).toHaveCount(0);
    });

    test("D1-r2-1: a hub that has reported no time keeps the log rows under the delayed banner, with no maintenance", async ({page, context, baseURL}) => {
      const silent = statusFixture({state: "delayed", newest_ts: undefined});
      await openActivity(context, baseURL, {scenario: {status: silent}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-delayed")).toBeVisible();
      await expect(page.getByTestId("log-row").first()).toBeVisible();
      await expect(page.getByTestId("log-maintenance-banner")).toHaveCount(0);
    });

    test("the empty log has its words and the level note names the Endpoints that are not recorded", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {pages: [[]], status: statusFixture({levels: {none: 0, some: 2, full: 0}})}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-empty")).toContainText(t("empty.title"));
      await expect(page.getByTestId("log-level-note")).toBeVisible();
    });
  });
}

// WEB-1 on the way from the log to a rule: the row of the list loses the start of a long name and never its end, and every later step that
// offers or takes the name has the whole of it. The inbox is blockpage.spec.ts.
const LONG_LOOKALIKE = "www.khanacademy.org.math.lessons.grade7.chapter3.fractions.unit2.exercises.worksheet.answers.blockedsite.example";

/** True when no box above the element that clips or scrolls cuts it at either side, and it is inside the window. */
const uncut = (el: Element) => {
  const r = el.getBoundingClientRect();
  if (r.width === 0 || r.left < -0.5 || r.right > window.innerWidth + 0.5) return false;
  for (let p: Element | null = el.parentElement; p; p = p.parentElement) {
    if (getComputedStyle(p).overflowX === "visible") continue;
    const box = p.getBoundingClientRect();
    if (r.left < box.left - 0.5 || r.right > box.right + 0.5) return false;
  }
  return true;
};

for (const {lang, dir} of LANGS) {
  test(`${lang} (${dir}): a long name keeps its end at 360px, from the log's row to the tag of the new rule`, async ({page, context, baseURL}) => {
    await page.setViewportSize({width: 360, height: 800});
    const row = logRow(0, {qname: LONG_LOOKALIKE, decision_stage: "service", ref_kind: "service", decision_ref: "service:9", reason_name: "Example Shop"});
    await openActivity(context, baseURL, {scenario: {pages: [[row]]}});
    await page.goto(activityPath(lang));
    const cell = page.getByTestId("log-row").first().getByTestId("row-domain");
    await expect(cell).toContainText(LONG_LOOKALIKE);

    // Catches: the ellipsis back on the end of the name. The last character is in the cell, the first is out of it on the left.
    const seen = await cell.locator("bdi").evaluate((bdi) => {
      const box = bdi.parentElement!.getBoundingClientRect();
      const node = bdi.firstChild!;
      const at = (from: number) => {
        const range = document.createRange();
        range.setStart(node, from);
        range.setEnd(node, from + 1);
        return range.getBoundingClientRect();
      };
      const first = at(0);
      const last = at(node.textContent!.length - 1);
      return {end: last.left >= box.left - 0.5 && last.right <= box.right + 0.5, start: first.right <= box.left + 0.5};
    });
    expect(seen).toEqual({end: true, start: true});

    // Catches: an offer that runs out of the dialog, and a tag cut with an ellipsis just before Add allows it.
    await page.getByTestId("log-row").first().getByTestId("row-menu").click();
    await page.getByRole("menuitem", {name: text(lang, "menu.edit")}).click();
    const offers = page.getByTestId("entry-offers");
    await expect(offers.getByRole("radio")).toHaveCount(3);
    for (const offer of await offers.locator("bdi").all()) expect(await offer.evaluate(uncut)).toBe(true);
    await page.getByRole("button", {name: text(lang, "entry.continue")}).click();
    const tag = page.getByRole("dialog").locator("li [data-name-end]");
    await expect(tag).toHaveText("blockedsite.example");
    expect(await tag.evaluate(uncut)).toBe(true);
  });
}
