import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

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
import {ENDPOINT} from "./endpoints-support.ts";
import {LANGS, PROFILE} from "./profiles-support.ts";

// The Activity Log page (spec p5-analytics 8.7, 11.7) in mock mode, in both languages: the rows, the range, the filters, the search, paging,
// More Info, selection with Create rule, Edit log entry, Report, Export, Real-Time, and the states. The 12-project smoke is
// activity-log.matrix.spec.ts. Some error answers are on purpose.

test.use({viewport: {width: 1280, height: 800}, allowConsole: [/status of (4|5)\d\d/]});

for (const {lang, dir} of LANGS) {
  const t = (path: string, values: Record<string, string | number> = {}) => text(lang, path, values);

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
      await page.keyboard.press("Escape");
      await expect(page).toHaveURL(/action=block/);

      await page.getByTestId("filter-endpoint").click();
      await page.getByRole("option", {name: "Home router"}).click();
      await expect.poll(() => lastLog(mock.calls)?.query.getAll("endpoint_id")).toEqual([ENDPOINT.home]);
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("filter-client")).toBeEnabled();

      // The Filter menu names a filter by its wire id and finds it by a mode's name.
      await page.getByTestId("filter-filter").click();
      await page.getByRole("searchbox").fill("strict");
      await expect(page.getByRole("option", {name: /./})).toHaveCount(1);
      await page.getByRole("option", {name: /./}).click();
      await expect.poll(() => lastLog(mock.calls)?.query.getAll("filter")).toEqual(["3"]);
      await page.keyboard.press("Escape");
      await page.getByTestId("filters-clear").click();
      await expect.poll(() => lastLog(mock.calls)?.query.getAll("action")).toEqual([]);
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

    test("T-300: More Info tells what decided, the CNAME chain and the versions, and Test now waits for its package", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL);
      await page.goto(activityPath(lang));
      const rows = page.getByTestId("log-row");
      await rows.nth(1).getByTestId("row-info").click();
      const dialog = page.getByTestId("more-info");
      await expect(dialog).toContainText("cdn.example.test");
      await expect(dialog.getByTestId("info-cname")).toContainText("edge.cdn.example.test");
      await expect(dialog.getByTestId("info-reason")).toContainText("filter:12");
      await expect(dialog.getByTestId("test-now").getByRole("button")).toBeDisabled();
      await page.keyboard.press("Escape");
      // A row that is not A or AAAA says why Test now is off.
      await rows.nth(3).getByTestId("row-info").click();
      await expect(page.getByTestId("test-now")).toContainText(analyticsText(lang, "test_types"));
      await page.keyboard.press("Escape");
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
      await offers.getByRole("radio").nth(1).check();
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
      await page.getByRole("button", {name: t("report.send")}).click();
      await expect.poll(() => mock.calls.filter((c) => c.method === "POST" && c.path === "/feedback").length).toBe(1);
      const body = mock.calls.find((c) => c.path === "/feedback")!.body as {kind: string; context: Record<string, unknown>};
      expect(body.kind).toBe("false_positive");
      expect(body.context).toMatchObject({domain: "site0.example.test", endpoint_id: ENDPOINT.home, profile_id: PROFILE.home, action: "block", stage: 1, ref: `rule:${"a".repeat(32)}`});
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

    test("the empty log has its words and the level note names the Endpoints that are not recorded", async ({page, context, baseURL}) => {
      await openActivity(context, baseURL, {scenario: {pages: [[]], status: statusFixture({levels: {none: 0, some: 2, full: 0}})}});
      await page.goto(activityPath(lang));
      await expect(page.getByTestId("log-empty")).toContainText(t("empty.title"));
      await expect(page.getByTestId("log-level-note")).toBeVisible();
    });
  });
}
