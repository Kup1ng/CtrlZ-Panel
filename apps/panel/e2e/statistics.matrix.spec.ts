import type {Page} from "@playwright/test";
import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {ENDPOINT} from "./endpoints-support.ts";
import {type Lang} from "./profiles-support.ts";
import {analyticsText, openStatistics, rangeButton, statisticsPath, statusFixture, summaryFixture, seriesFixture, topFixture, unavailable, type Scenario} from "./statistics-support.ts";

// The smoke case of the Statistics page (spec p5-analytics 11.7, 17.1) on all 12 projects (three widths, two languages, two themes): it
// renders in the project's language, direction and theme, has no sideways scroll, carries dark text on the accent, and has no serious or
// critical axe violation, in each state the page has.

type Case = {name: string; query?: string; scenario?: Scenario; ready: (page: Page, lang: Lang) => Promise<void>};

const shown = (page: Page, id: string) => expect(page.getByTestId(id)).toBeVisible();

const EMPTY = {queries: 0, blocked: 0, bypassed: 0, redirected: 0, refused: 0};

const CASES: Case[] = [
  {name: "default", ready: async (p) => {
    await shown(p, "stats-kpis");
    await shown(p, "stats-security");
    await expect(p.getByTestId("stats-endpoints").getByTestId("ranked-list")).toBeVisible();
  }},
  {name: "refined", query: `?endpoint=${ENDPOINT.home}&category=17&range=7d`, ready: async (p) => {
    await shown(p, "refine-chips");
    await expect(p.getByTestId("chip-endpoint")).toBeVisible();
  }},
  {name: "custom-range", ready: async (p, lang) => {
    await rangeButton(p, lang).click();
    await p.getByRole("option", {name: analyticsText(lang, "stats.range.custom")}).click();
    await shown(p, "custom-range");
  }},
  {name: "rule-picker", query: "?ruleDialog=add-edit-rule", ready: async (p) => shown(p, "rule-profile-picker")},
  {name: "empty", scenario: {summary: summaryFixture({current: EMPTY, previous: EMPTY}), series: seriesFixture({points: []}), top: (by) => topFixture(by, {items: [], total: 0})}, ready: async (p) => {
    await shown(p, "stats-kpis");
    await shown(p, "stats-chart");
  }},
  {name: "partial", scenario: {summary: summaryFixture({coverage: {from: 0, to: 1, share: 0.6, reasons: ["level", "shed"]}})}, ready: async (p) => {
    await expect(p.getByTestId("partial-data").first()).toBeVisible();
  }},
  {name: "maintenance", scenario: {status: statusFixture({state: "unavailable"}), summary: unavailable(), series: unavailable(), top: () => unavailable()}, ready: async (p) => shown(p, "stats-maintenance")},
];

// The 503 of the maintenance case is an answer on purpose.
test.use({allowConsole: [/status of 5\d\d/]});

for (const c of CASES) {
  test(`${c.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    await openStatistics(context, baseURL, {scenario: c.scenario, theme: matrix!.theme});
    const response = await page.goto(statisticsPath(matrix!.lang, c.query));
    await c.ready(page, matrix!.lang);
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `statistics-${c.name}`});
  });
}
