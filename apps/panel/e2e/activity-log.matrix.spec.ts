import type {Page} from "@playwright/test";
import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import {activityPath, logRow, openActivity, ROWS, statusFixture, unavailable, type Scenario} from "./activity-log-support.ts";
import {type Lang} from "./profiles-support.ts";

// The smoke case of the Activity Log (spec p5-analytics 11.7, 17.1) on all 12 projects (three widths, two languages, two themes): it renders in
// the project's language, direction and theme, has no sideways scroll at 375, carries dark text on the accent, and has no serious or critical
// axe violation, in each state the page has.

type Case = {name: string; query?: string; scenario?: Scenario; ready: (page: Page, lang: Lang) => Promise<void>};

const rows = (page: Page) => page.getByTestId("log-row");

const CASES: Case[] = [
  {name: "default", ready: async (p) => {
    await expect(rows(p)).toHaveCount(ROWS.length);
  }},
  {name: "selecting", ready: async (p) => {
    await rows(p).first().locator("[data-row-main]").click();
    await expect(p.getByTestId("log-selection-bar")).toBeVisible();
  }},
  {name: "more-info", ready: async (p) => {
    await rows(p).nth(1).getByTestId("row-info").click();
    await expect(p.getByTestId("more-info")).toBeVisible();
  }},
  {name: "filter-menu", ready: async (p) => {
    await p.getByTestId("filter-action").click();
    await expect(p.getByTestId("filter-action-list")).toBeVisible();
  }},
  {name: "realtime", query: "?range=realtime", ready: async (p) => {
    await expect(p.getByTestId("live-bar")).toBeVisible();
    await expect(rows(p).first()).toBeVisible();
  }},
  {name: "empty", scenario: {pages: [[]]}, ready: async (p) => {
    await expect(p.getByTestId("log-empty")).toBeVisible();
  }},
  {name: "wrapped", scenario: {pages: [[logRow(0, {qname: `${"very-long-label-".repeat(8)}.example.test`, cname_chain: ["a.example.test"], rcode: 3, traffic_cat: 14})]]}, ready: async (p) => {
    await expect(rows(p)).toHaveCount(1);
  }},
  {name: "maintenance", scenario: {status: statusFixture({state: "unavailable"}), logs: () => unavailable()}, ready: async (p) => {
    await expect(p.getByTestId("log-maintenance-banner")).toBeVisible();
  }},
];

// The 503 of the maintenance case is an answer on purpose.
test.use({allowConsole: [/status of 5\d\d/]});

for (const c of CASES) {
  test(`${c.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    await openActivity(context, baseURL, {scenario: c.scenario, theme: matrix!.theme});
    const response = await page.goto(activityPath(matrix!.lang, c.query));
    await c.ready(page, matrix!.lang);
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `activity-log-${c.name}`});
  });
}
