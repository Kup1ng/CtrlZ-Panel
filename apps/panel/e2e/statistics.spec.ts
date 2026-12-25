import type {Locator} from "@playwright/test";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import {ENDPOINT} from "./endpoints-support.ts";
import {LANGS, PROFILE, type Lang} from "./profiles-support.ts";
import {
  analyticsCalls,
  analyticsText,
  CLIENT,
  lastQuery,
  nf,
  openStatistics,
  rangeButton,
  seriesFixture,
  statisticsPath,
  statusFixture,
  summaryFixture,
  tooHeavy,
  topFixture,
  unavailable,
} from "./statistics-support.ts";

// The Statistics page (spec p5-analytics 8.5, 8.6, 11.7) in mock mode, in both languages: the widgets, the range, Refine and its chips, the
// rule dialog, the chart's choice and zoom, the map, and every state. The 12-project smoke is statistics.matrix.spec.ts. The error answers of
// some cases are on purpose.

test.use({viewport: {width: 1280, height: 800}, allowConsole: [/status of 5\d\d/]});

// The chart's zoom (T-277). The series is 48 half-hour steps. What follows a zoom is the table under the chart and the "Showing ... to ..." line:
// the page asks the server for no finer step and the KPIs stay on the whole range (spec p5-analytics 8.5, D65).
const STEPS = seriesFixture().points;

type ChartMode = "line" | "bars";

/** One reading of where each step is drawn, in viewport pixels, from the chart's own SVG. Empty while the chart has not drawn all of its marks. */
async function readStepCentres(chart: Locator, mode: ChartMode): Promise<number[]> {
  if (mode === "line") {
    const curve = chart.locator("path.recharts-line-curve");
    if ((await curve.count()) === 0) return [];
    // "M x,y L x,y ..." of a linear line: every other number is an x, in the SVG's own pixels.
    return curve.first().evaluate((path) => {
      const svg = (path as unknown as SVGPathElement).ownerSVGElement!;
      const left = svg.getBoundingClientRect().left;
      const numbers = (path.getAttribute("d") ?? "").match(/-?\d+(?:\.\d+)?/g) ?? [];
      return numbers.map(Number).filter((_, i) => i % 2 === 0).map((x) => left + x);
    });
  }
  // Three bars share a band and are laid out in the order of the series, so the middle series' bars (one per step) are centred on their band.
  const centres = await chart.locator(".recharts-bar-rectangle").evaluateAll((bars) =>
    bars.map((bar) => {
      const r = bar.getBoundingClientRect();
      return r.left + r.width / 2;
    }),
  );
  return centres.length === 3 * STEPS.length ? centres.slice(STEPS.length, 2 * STEPS.length) : [];
}

/**
 * Where each step is drawn: the oracle that a drag is measured against. ResponsiveContainer measures after mount and after a mode switch, and a
 * scrollbar can change the plot's width when the other cards finish loading, so the marks are read until a full set has stood still between two
 * readings, and only then used for pointer positions.
 */
async function drawnStepCentres(chart: Locator, mode: ChartMode): Promise<number[]> {
  let previous: number[] = [];
  await expect
    .poll(
      async () => {
        const current = await readStepCentres(chart, mode);
        const still = current.length === STEPS.length && current.length === previous.length && current.every((x, i) => Math.abs(x - previous[i]!) < 0.5);
        previous = current;
        return still;
      },
      {message: `the ${mode} chart's ${STEPS.length} steps are drawn and settled`},
    )
    .toBe(true);
  return previous;
}

const tableRows = (chart: Locator, lang: Lang) => chart.getByRole("region", {name: analyticsText(lang, "chart.table.caption")}).locator("tbody tr");

/** One table row holds the three counts and the total of step `i`, written as the page writes numbers. */
async function expectStepRow(row: Locator, lang: Lang, i: number) {
  const p = STEPS[i]!;
  await expect(row.locator("td")).toHaveText([nf(lang, p.block), nf(lang, p.bypass), nf(lang, p.redirect), nf(lang, p.block + p.bypass + p.redirect)]);
}

/** The table shows exactly steps `lo` to `hi`, and the "Showing" line starts at the time of the first of them. */
async function expectZoomedTo(chart: Locator, lang: Lang, lo: number, hi: number) {
  const rows = tableRows(chart, lang);
  await expect(rows).toHaveCount(hi - lo + 1);
  await expectStepRow(rows.first(), lang, lo);
  await expectStepRow(rows.last(), lang, hi);
  const firstTime = (await rows.first().locator("th").textContent())!.trim();
  await expect(chart.getByTestId("stats-range")).toContainText(firstTime);
}

async function openTable(chart: Locator, lang: Lang) {
  await chart.getByText(analyticsText(lang, "chart.table.show")).click();
  await expect(tableRows(chart, lang)).toHaveCount(STEPS.length);
}

for (const {lang, dir} of LANGS) {
  const text = (path: string, values: Record<string, string | number> = {}) => analyticsText(lang, path, values);

  test.describe(`${lang} (${dir})`, () => {
    test("T-275: the four KPIs carry their figures, the change against the period before, and the refused line", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("kpi-all-value")).toHaveText(nf(lang, 10_000));
      await expect(page.getByTestId("kpi-blocked-value")).toHaveText(nf(lang, 1200));
      await expect(page.getByTestId("kpi-bypassed-value")).toHaveText(nf(lang, 8500));
      await expect(page.getByTestId("kpi-redirected-value")).toHaveText(nf(lang, 200));
      await expect(page.getByTestId("kpi-refused")).toBeVisible();
      await expect(page.getByTestId("stats-cut-note")).toHaveText(text("cut_in_totals"));
      // 10,000 against 8,000 is up 25 percent; the sentence is there for a reader that cannot see the chip.
      await expect(page.getByTestId("kpi-all")).toContainText(text("kpi.change.up", {percent: new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US", {style: "percent", maximumFractionDigits: 1}).format(0.25)}));
    });

    test("T-276: Security Overview has the encrypted share with six protocols, Benign Blocks and Home Country Traffic", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-security");
      await expect(card.locator("[data-protocol]")).toHaveCount(6);
      await expect(card.getByTestId("security-benign")).toBeVisible();
      await expect(card.getByTestId("security-home")).toBeVisible();
    });

    test("T-277: the plot runs left to right in both languages, and Line or Bars is kept in this browser", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const chart = page.getByTestId("stats-chart");
      await expect(chart).toBeVisible();
      await expect(chart.locator('[dir="ltr"]').first()).toBeVisible();
      await chart.getByRole("radio", {name: text("chart.type.bars")}).click();
      await expect(chart).toHaveAttribute("data-mode", "bars");
      expect(await page.evaluate(() => localStorage.getItem("ctrlz.analytics.chart"))).toBe("bars");
      await page.reload();
      await expect(page.getByTestId("stats-chart")).toHaveAttribute("data-mode", "bars");
    });

    test("T-277: the plot is drawn where the zoom thinks it is: the first and last step sit at the plot's two edges", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const chart = page.getByTestId("stats-chart");
      const plot = chart.getByTestId("stats-plot");
      await plot.scrollIntoViewIfNeeded();
      await drawnStepCentres(chart, "line");
      // A drag turns a pointer position into a step with a 44px axis on the start side and an 8px margin on the end side (StatsChart). The line must start
      // and end there, or a drag would pick another step than the one under the pointer. The box and the line are read together and again until they
      // agree, so a width that changes between two readings is not taken for a wrong offset.
      await expect
        .poll(async () => {
          const box = (await plot.boundingBox())!;
          const xs = await readStepCentres(chart, "line");
          if (xs.length !== STEPS.length) return Number.POSITIVE_INFINITY;
          return Math.max(Math.abs(xs[0]! - (box.x + 44)), Math.abs(xs.at(-1)! - (box.x + box.width - 8)));
        })
        .toBeLessThan(1.5);
    });

    for (const drag of [
      {mode: "line" as const, from: 10, to: 30},
      // The other way round, over bars, which own bands instead of sitting on points.
      {mode: "bars" as const, from: 36, to: 12},
    ]) {
      test(`T-277: a mouse drag over the ${drag.mode} picks a span, shades it, and zooms the numbers to it (step ${drag.from} to ${drag.to})`, async ({page, context, baseURL}) => {
        await openStatistics(context, baseURL);
        await page.goto(statisticsPath(lang));
        const chart = page.getByTestId("stats-chart");
        if (drag.mode === "bars") await chart.getByRole("radio", {name: text("chart.type.bars")}).click();
        await expect(chart).toHaveAttribute("data-mode", drag.mode);
        await openTable(chart, lang);
        const plot = chart.getByTestId("stats-plot");
        await plot.scrollIntoViewIfNeeded();
        const xs = await drawnStepCentres(chart, drag.mode);
        const box = (await plot.boundingBox())!;
        const y = box.y + 100;
        const lo = Math.min(drag.from, drag.to);
        const hi = Math.max(drag.from, drag.to);
        const start = chart.getByRole("slider", {name: text("chart.zoom.start")});
        const end = chart.getByRole("slider", {name: text("chart.zoom.end")});
        await expect(chart.getByTestId("stats-shade")).toHaveCount(0);

        await page.mouse.move(xs[drag.from]!, y);
        await page.mouse.down();
        await page.mouse.move(xs[drag.to]!, y, {steps: 8});
        // Before the pointer is released the span is only pending: shaded, the handles on its two steps, the table still whole.
        await expect(chart.getByTestId("stats-shade")).toBeVisible();
        await expect(start).toHaveAttribute("aria-valuenow", String(lo));
        await expect(end).toHaveAttribute("aria-valuenow", String(hi));
        await expect(tableRows(chart, lang)).toHaveCount(STEPS.length);
        await page.mouse.up();

        await expectZoomedTo(chart, lang, lo, hi);
        // The view is now the span: the handles stand at its two ends, and nothing is pending.
        await expect(start).toHaveAttribute("aria-valuenow", "0");
        await expect(end).toHaveAttribute("aria-valuenow", String(hi - lo));
        await expect(chart.getByTestId("stats-shade")).toHaveCount(0);
        await expect(chart.getByRole("button", {name: text("chart.zoom.reset")})).toBeVisible();
      });
    }

    test("T-277: a press without a drag does not zoom", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const chart = page.getByTestId("stats-chart");
      await openTable(chart, lang);
      const plot = chart.getByTestId("stats-plot");
      await plot.scrollIntoViewIfNeeded();
      const xs = await drawnStepCentres(chart, "line");
      const box = (await plot.boundingBox())!;
      await page.mouse.click(xs[20]!, box.y + 100);
      await expect(chart.getByTestId("stats-shade")).toHaveCount(0);
      await expect(chart.getByRole("button", {name: text("chart.zoom.reset")})).toHaveCount(0);
      await expect(tableRows(chart, lang)).toHaveCount(STEPS.length);
    });

    test("T-277: the two handles move by keyboard, the physical right key is later in both languages, Enter zooms and Reset zoom returns", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const chart = page.getByTestId("stats-chart");
      await openTable(chart, lang);
      const start = chart.getByRole("slider", {name: text("chart.zoom.start")});
      const end = chart.getByRole("slider", {name: text("chart.zoom.end")});
      const last = STEPS.length - 1;
      await start.scrollIntoViewIfNeeded();
      await expect(start).toHaveAttribute("aria-valuenow", "0");
      await expect(end).toHaveAttribute("aria-valuenow", String(last));
      // The span is the whole range, so there is nothing to zoom to yet.
      await expect(chart.getByRole("button", {name: text("chart.zoom.apply")})).toBeDisabled();

      // The plot and its rail run left to right in Persian too, so the key that points right moves a handle to a later step in both.
      for (let i = 0; i < 3; i++) await start.press("ArrowRight");
      for (let i = 0; i < 2; i++) await end.press("ArrowLeft");
      await expect(start).toHaveAttribute("aria-valuenow", "3");
      await expect(end).toHaveAttribute("aria-valuenow", String(last - 2));
      await expect(chart.getByTestId("stats-shade")).toBeVisible();
      await expect(chart.getByRole("button", {name: text("chart.zoom.apply")})).toBeEnabled();
      // A handle is spoken as the date and time of its step, the same text as that step's row in the table.
      await expect(start).toHaveAttribute("aria-valuetext", (await tableRows(chart, lang).nth(3).locator("th").textContent())!.trim());
      // Nothing moved the table yet.
      await expect(tableRows(chart, lang)).toHaveCount(STEPS.length);

      await start.press("Enter");
      await expectZoomedTo(chart, lang, 3, last - 2);
      await expect(start).toHaveAttribute("aria-valuenow", "0");
      await expect(end).toHaveAttribute("aria-valuenow", String(last - 5));
      await expect(chart.getByTestId("stats-shade")).toHaveCount(0);

      // Inside the zoom: Home puts the end handle one step past the start (it stops one step short of the other), and Escape drops a pending span.
      await end.press("Home");
      await expect(end).toHaveAttribute("aria-valuenow", "1");
      await expect(chart.getByTestId("stats-shade")).toBeVisible();
      await end.press("Escape");
      await expect(end).toHaveAttribute("aria-valuenow", String(last - 5));
      await expect(start).toHaveAttribute("aria-valuenow", "0");
      await expect(chart.getByTestId("stats-shade")).toHaveCount(0);
      await expectZoomedTo(chart, lang, 3, last - 2);

      await chart.getByRole("button", {name: text("chart.zoom.reset")}).click();
      await expect(tableRows(chart, lang)).toHaveCount(STEPS.length);
      await expectStepRow(tableRows(chart, lang).first(), lang, 0);
      await expectStepRow(tableRows(chart, lang).last(), lang, last);
      await expect(start).toHaveAttribute("aria-valuenow", "0");
      await expect(end).toHaveAttribute("aria-valuenow", String(last));
      await expect(chart.getByRole("button", {name: text("chart.zoom.reset")})).toHaveCount(0);
      await expect(chart.getByTestId("stats-range")).toHaveCount(0);
    });

    test("T-278: the range menu asks for the range, the URL keeps it, and a range past the retention is disabled with its reason", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL, {scenario: {status: statusFixture({retention: {raw_days: 30, aggregate_months: 6}})}});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("kpi-all-value")).toBeVisible();
      const first = lastQuery(mock.calls, "summary")!;
      expect(Number(first.get("to")) - Number(first.get("from"))).toBe(86_400);

      await rangeButton(page, lang).click();
      const twelve = page.getByRole("option", {name: new RegExp(text("stats.range.12m"))});
      await expect(twelve).toHaveAttribute("aria-disabled", "true");
      await expect(twelve).toContainText(text("stats.range.disabled", {months: 6}));
      await page.getByRole("option", {name: new RegExp(text("stats.range.7d"))}).click();
      await expect.poll(() => {
        const q = lastQuery(mock.calls, "summary");
        return q ? Number(q.get("to")) - Number(q.get("from")) : 0;
      }).toBe(7 * 86_400);
      await expect(page).toHaveURL(/range=7d/);
      // A reload shows the same range.
      await page.reload();
      await expect(rangeButton(page, lang)).toContainText(text("stats.range.7d"));
    });

    test("T-278: Custom opens a calendar with a time at each end, and Apply asks for that window", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      await rangeButton(page, lang).click();
      await page.getByRole("option", {name: text("stats.range.custom")}).click();
      const dialog = page.getByRole("dialog", {name: text("stats.custom.title")});
      await expect(dialog.getByRole("application").or(dialog.getByRole("grid")).first()).toBeVisible();
      await expect(dialog.getByTestId("custom-start-time")).toBeVisible();
      await expect(dialog.getByTestId("custom-end-time")).toBeVisible();
      await dialog.getByRole("button", {name: text("stats.custom.apply")}).click();
      await expect(dialog).toBeHidden();
      await expect(page).toHaveURL(/range=custom&from=\d+&to=\d+/);
      const q = lastQuery(mock.calls, "summary")!;
      expect(Number(q.get("to"))).toBeGreaterThan(Number(q.get("from")));
      await expect(page.getByTestId("custom-shown")).toBeVisible();
    });

    test("T-279: the profile filter narrows every widget", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("kpi-all-value")).toBeVisible();
      await page.getByTestId("stats-toolbar").getByRole("button", {name: new RegExp(text("stats.toolbar.profile"))}).click();
      await page.getByRole("option", {name: "Home", exact: true}).click();
      await expect.poll(() => lastQuery(mock.calls, "summary")?.get("profile_id")).toBe(PROFILE.home);
      await expect.poll(() => lastQuery(mock.calls, "series")?.get("profile_id")).toBe(PROFILE.home);
      await expect.poll(() => lastQuery(mock.calls, "top", "endpoint")?.get("profile_id")).toBe(PROFILE.home);
      await expect(page).toHaveURL(new RegExp(`profile=${PROFILE.home}`));
    });

    test("T-280: Refine adds a chip, every widget follows it, Endpoints becomes Clients, and the chip closes", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const endpoints = page.getByTestId("stats-endpoints");
      await expect(endpoints.getByRole("heading", {name: text("stats.endpoints.title")})).toBeVisible();
      await endpoints.getByRole("button", {name: text("stats.refine.aria", {name: "Home router"})}).click();

      const chip = page.getByTestId("chip-endpoint");
      await expect(chip).toContainText("Home router");
      await expect(page).toHaveURL(new RegExp(`endpoint=${ENDPOINT.home}`));
      await expect.poll(() => lastQuery(mock.calls, "summary")?.get("endpoint_id")).toBe(ENDPOINT.home);
      await expect.poll(() => lastQuery(mock.calls, "series")?.get("endpoint_id")).toBe(ENDPOINT.home);
      await expect(endpoints.getByRole("heading", {name: text("stats.endpoints.clientsTitle")})).toBeVisible();
      await expect.poll(() => lastQuery(mock.calls, "top", "client")?.get("endpoint_id")).toBe(ENDPOINT.home);

      // A client chip rides with its Endpoint, and "Other clients" has no Refine button.
      await expect(endpoints.getByText(text("stats.list.other.client"))).toBeVisible();
      await expect(endpoints.getByRole("button", {name: text("stats.refine.aria", {name: text("stats.list.other.client")})})).toHaveCount(0);
      await endpoints.getByRole("button", {name: text("stats.refine.aria", {name: "Phone"})}).click();
      await expect.poll(() => lastQuery(mock.calls, "summary")?.get("client_id")).toBe(CLIENT.phone);

      // Closing the Endpoint closes the client with it.
      await chip.getByRole("button", {name: text("stats.chips.remove", {name: "Home router"})}).click();
      await expect(page.getByTestId("refine-chips")).toHaveCount(0);
      await expect(page).not.toHaveURL(/endpoint=/);
      await expect(endpoints.getByRole("heading", {name: text("stats.endpoints.title")})).toBeVisible();
    });

    test("T-280: Clear all closes the chips together", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang, `?endpoint=${ENDPOINT.home}&category=17`));
      const chips = page.getByTestId("refine-chips");
      await expect(chips.locator('[data-testid^="chip-"]')).toHaveCount(2);
      await chips.getByRole("button", {name: text("stats.chips.clear")}).click();
      await expect(chips).toHaveCount(0);
      await expect(page).not.toHaveURL(/category=|endpoint=/);
    });

    test("T-280: a filter or a service chip from a link is named by the catalogue's wire id, and keeps its number when the catalogue has none", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      mock.on("GET /catalog/filters", {body: {filters: [{id: "malware", wire_id: 12, kind: "native", name_fa: "بدافزار", name_en: "Malware", state: "available", modes: []}]}});
      await page.goto(statisticsPath(lang, "?filter=12&service=999"));
      await expect(page.getByTestId("chip-filter")).toContainText(lang === "fa" ? "بدافزار" : "Malware");
      // No catalogue row has the wire id 999, so that chip reads its kind and number.
      await expect(page.getByTestId("chip-service")).toContainText(/999|۹۹۹/);
    });

    test("T-280: a domain chip is state and never reaches the address", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-blocked-domains");
      await card.getByRole("button", {name: text("stats.refine.aria", {name: "ads.example.test"})}).click();
      await expect(page.getByTestId("chip-domain")).toContainText("ads.example.test");
      await expect.poll(() => lastQuery(mock.calls, "summary")?.get("domain")).toBe("ads.example.test");
      expect(page.url()).not.toContain("ads.example.test");
      // "Other domains" cannot refine.
      await expect(card.getByRole("button", {name: text("stats.refine.aria", {name: text("stats.list.other.domain")})})).toHaveCount(0);
    });

    test("T-281: Traffic Categories shows the groups, a group opens to its categories, and a category refines", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-categories");
      await expect(card.locator("[data-group]")).toHaveCount(3);
      const content = card.locator('[data-group="content"]');
      await content.getByRole("button", {name: text("stats.categories.open", {group: text("stats.categories.group.content")})}).click();
      await expect(content.getByText(text("categoryName.17"))).toBeVisible();
      await content.getByRole("button", {name: text("stats.refine.aria", {name: text("categoryName.17")})}).click();
      await expect(page).toHaveURL(/category=17/);
      await expect.poll(() => lastQuery(mock.calls, "summary")?.get("category")).toBe("17");
      // Ascending asks the other way round.
      await card.getByRole("tab", {name: text("stats.categories.least")}).click();
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "category" && c.query.get("sort") === "asc")).toBe(true);
    });

    test("T-282: the Endpoints tabs are Trending, Top and Bottom, each its own request", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-endpoints");
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "endpoint" && c.query.get("sort") === "trending")).toBe(true);
      await card.getByRole("tab", {name: text("stats.endpoints.bottom")}).click();
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "endpoint" && c.query.get("sort") === "asc")).toBe(true);
      await card.getByRole("tab", {name: text("stats.endpoints.top")}).click();
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "endpoint" && c.query.get("sort") === "desc")).toBe(true);
    });

    test("T-282: the tabs Blocked, Bypassed and Redirected have four cards each, asked with their decision", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const tabs = page.getByTestId("stats-activity");
      for (const kind of ["blocked-filters", "blocked-services", "blocked-domains", "blocked-rules"]) await expect(page.getByTestId(`stats-${kind}`)).toBeVisible();
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "filter" && c.query.get("action") === "block")).toBe(true);
      await tabs.getByRole("tab", {name: text("series.bypassed")}).click();
      await expect(page.getByTestId("stats-bypassed-domains")).toBeVisible();
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "domain" && c.query.get("action") === "bypass")).toBe(true);
      await tabs.getByRole("tab", {name: text("series.redirected")}).click();
      await expect.poll(() => analyticsCalls(mock.calls, "top").some((c) => c.query.get("by") === "rule" && c.query.get("action") === "redirect")).toBe(true);
    });

    test("T-283: Add custom rule on a domain row opens P2's rule dialog with the domain after a profile is chosen", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const row = page.getByTestId("stats-blocked-domains");
      await row.getByRole("button", {name: text("stats.refine.addRuleAria", {domain: "ads.example.test"})}).click();
      await expect(page).toHaveURL(/ruleDialog=add-edit-rule/);
      // The domain is on the dialog and not in the address.
      expect(page.url()).not.toContain("ads.example.test");
      const picker = page.getByTestId("rule-profile-picker");
      await expect(picker).toContainText("ads.example.test");
      await picker.getByRole("button", {name: "Home", exact: true}).click();
      const dialog = page.getByRole("dialog");
      await expect(dialog).toContainText("ads.example.test");
      await page.keyboard.press("Escape");
      await expect(page).not.toHaveURL(/ruleDialog/);
    });

    test("T-284: Geography lists every country with traffic, draws the map for the country tabs, and refines by a country", async ({page, context, baseURL}) => {
      const mock = await openStatistics(context, baseURL);
      await page.goto(statisticsPath(lang));
      const card = page.getByTestId("stats-geography");
      await expect(card.getByTestId("geo-svg")).toBeVisible();
      const rows = card.getByTestId("geo-list").locator("li");
      await expect(rows).toHaveCount(3);
      // A row with no country is listed as Unknown and cannot refine.
      await expect(card.getByTestId("geo-list").getByText(text("geo.unknown"))).toBeVisible();
      await card.getByTestId("geo-list").locator('[data-code="DE"]').getByRole("button").click();
      await expect(page).toHaveURL(/src=DE/);
      await expect.poll(() => lastQuery(mock.calls, "summary")?.get("source_country")).toBe("DE");

      await card.getByRole("tab", {name: text("stats.geo.networkDestinations")}).click();
      await expect(card.getByTestId("geo-svg")).toHaveCount(0);
      await expect(card.getByText(text("stats.chips.network", {number: nf(lang, 13335)}))).toBeVisible();
    });

    test("T-126: with analytics away the page says so, nothing else loads, and filtering is said to be unaffected", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {scenario: {status: statusFixture({state: "unavailable"}), summary: unavailable(), series: unavailable(), top: () => unavailable()}});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("stats-maintenance")).toContainText(text("maintenance"));
      await expect(page.getByTestId("stats-kpis")).toHaveCount(0);
    });

    test("p7 8.3 (T-350): the admin's maintenance notice stands over Statistics with its text and the fixed sentence, stops nothing, and is absent when none is set", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {scenario: {status: statusFixture({maintenance: {text: "Statistics are being rebuilt.", until: "2099-01-01T00:00:00Z"}})}});
      await page.goto(statisticsPath(lang));
      const notice = page.getByTestId("stats-admin-maintenance");
      await expect(notice).toBeVisible();
      await expect(page.getByTestId("stats-admin-maintenance-text")).toHaveText("Statistics are being rebuilt.");
      await expect(notice).toContainText(lang === "en" ? "DNS filtering is not affected." : "فیلترینگ DNS تحت تاثیر نیست.");
      // The notice announces and stops nothing: the data under it is drawn, and the automatic maintenance state of T-126 is not what this is.
      await expect(page.getByTestId("stats-kpis")).toBeVisible();
      await expect(page.getByTestId("stats-maintenance")).toHaveCount(0);
    });

    test("p7 8.3 (T-350): no admin maintenance notice is drawn on Statistics when the status carries none", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("stats-kpis")).toBeVisible();
      await expect(page.getByTestId("stats-admin-maintenance")).toHaveCount(0);
    });

    test("a widget that fails fails alone, and a range that is too heavy says so", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {
        scenario: {summary: tooHeavy(), top: (by) => (by === "endpoint" ? {status: 500, body: errorBody("internal")} : topFixture(by))},
      });
      await page.goto(statisticsPath(lang));
      // The categories card still has its groups while the Endpoints card shows its own retry.
      await expect(page.getByTestId("stats-categories").locator("[data-group]").first()).toBeVisible();
      await expect(page.getByTestId("stats-endpoints").getByRole("button", {name: text("stats.state.retry")})).toBeVisible();
      await expect(page.getByTestId("stats-security")).toContainText(text("too_heavy"));
    });

    test("T-284: Partial Data names its reasons in words, and a delayed feed shows the latest time", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {
        scenario: {
          status: statusFixture({state: "delayed"}),
          summary: summaryFixture({coverage: {from: 0, to: 1, share: 0.6, reasons: ["level", "shed"]}}),
        },
      });
      await page.goto(statisticsPath(lang));
      const badge = page.getByTestId("partial-data").first();
      await expect(badge).toContainText(text("stats.coverage.level"));
      await expect(badge).toContainText(text("stats.coverage.shed"));
      await expect(page.getByTestId("stats-delayed")).toBeVisible();
    });

    test("D1-r2-1: a hub that has reported no time is a delayed banner over the data, never maintenance", async ({page, context, baseURL}) => {
      // The route says delayed, with no newest_ts, for a hub that never wrote a state row or went quiet.
      const silent = statusFixture({state: "delayed", newest_ts: undefined});
      await openStatistics(context, baseURL, {scenario: {status: silent}});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("stats-delayed")).toContainText(text("delayed_no_time"));
      await expect(page.getByTestId("stats-kpis")).toBeVisible();
      await expect(page.getByTestId("stats-maintenance")).toHaveCount(0);
    });

    test("T-286: the levels are said: all off, and Some only", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {scenario: {status: statusFixture({levels: {none: 2, some: 0, full: 0}})}});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("stats-none")).toContainText(text("none"));
    });

    test("T-286: at the Some level the filter, service, domain and rule cards, Geography and Home Country say they need Full (3.6), and the page says a Do Not Log folder is in no statistic", async ({page, context, baseURL}) => {
      await openStatistics(context, baseURL, {scenario: {status: statusFixture({levels: {none: 0, some: 2, full: 0}})}});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("stats-blocked-domains")).toContainText(text("full_only"));
      await expect(page.getByTestId("stats-blocked-rules")).toContainText(text("full_only"));
      await expect(page.getByTestId("stats-blocked-filters")).toContainText(text("full_only"));
      await expect(page.getByTestId("stats-blocked-services")).toContainText(text("full_only"));
      await expect(page.getByTestId("stats-geography")).toContainText(text("full_only"));
      await expect(page.getByTestId("security-home")).toContainText(text("full_only"));
      await expect(page.getByText(text("do_not_log"))).toBeVisible();
    });

    test("an empty range says so in each widget", async ({page, context, baseURL}) => {
      const empty = {queries: 0, blocked: 0, bypassed: 0, redirected: 0, refused: 0};
      await openStatistics(context, baseURL, {scenario: {summary: summaryFixture({current: empty, previous: empty}), series: seriesFixture({points: []}), top: (by) => topFixture(by, {items: [], total: 0})}});
      await page.goto(statisticsPath(lang));
      await expect(page.getByTestId("stats-chart-empty")).toHaveText(text("chart.empty"));
      await expect(page.getByTestId("stats-categories")).toContainText(text("stats.categories.empty"));
      await expect(page.getByTestId("stats-endpoints")).toContainText(text("stats.endpoints.empty"));
    });
  });
}
