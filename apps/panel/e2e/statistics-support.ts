import type {Page} from "@playwright/test";
import type {components} from "@ctrlz/api-client/generated/panel.d.ts";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import type {MockCall, MockHandler, MockKey, MockReply} from "@ctrlz/api-client/testing/mock.ts";
import {uid} from "@ctrlz/api-client/testing/screenFixtures.ts";

import enAnalytics from "../../../packages/i18n/messages/en/analytics.json";
import faAnalytics from "../../../packages/i18n/messages/fa/analytics.json";

import {ENDPOINT} from "./endpoints-support.ts";
import {openProfiles, type Lang} from "./profiles-support.ts";

// What the Statistics spec shares (spec p5-analytics 8.5, 11.7), in mock mode: the answers of the analytics routes for one fixed period, the
// handlers that serve them and count what the page asked, and the page's own words.

type Summary = components["schemas"]["AnalyticsSummary"];
type Series = components["schemas"]["AnalyticsSeries"];
type Top = components["schemas"]["AnalyticsTop"];
type Status = components["schemas"]["AnalyticsStatus"];
type Coverage = components["schemas"]["AnalyticsCoverage"];

export const WHOLE: Coverage = {from: 0, to: 1, share: 1, reasons: []};
export const CLIENT = {phone: uid("cl", 1)} as const;
export const FILTER_KEY = "filter:12";

const RANGE = {from: 1_700_000_000, to: 1_700_086_400, step: "30m", tz: "Asia/Tehran", tz_snapped: false} as const;
const counts = (queries: number, blocked: number, bypassed: number, redirected: number, refused: number) => ({queries, blocked, bypassed, redirected, refused});

export const summaryFixture = (over: Partial<Summary> = {}): Summary => ({
  range: RANGE,
  current: counts(10_000, 1200, 8500, 200, 100),
  previous: counts(8000, 1500, 6300, 200, 0),
  encrypted: {share: 0.4, by_protocol: {udp: 3000, tcp: 1000, doh: 4000, dot: 1000, doq: 500, doh3: 500}},
  benign_blocks: {count: 400, share: 0.33},
  home_country: {share: 0.8, countries: [{code: "IR", queries: 8000}], coverage: WHOLE},
  coverage: WHOLE,
  ...over,
});

export const seriesFixture = (over: Partial<Series> = {}): Series => ({
  range: RANGE,
  points: Array.from({length: 48}, (_, i) => ({t: RANGE.from + i * 1800, block: 20 + (i % 7), bypass: 150 + i, redirect: 3})),
  coverage: WHOLE,
  ...over,
});

const item = (key: string | undefined, queries: number, extra: Partial<Top["items"][number]> = {}) => ({key, queries, share: queries / 10_000, ...extra});

/** One list per dimension, the same whatever the sort: the spec reads what was asked from the calls. */
export function topFixture(by: string, over: Partial<Top> = {}): Top {
  const items: Top["items"] =
    by === "endpoint"
      ? [item(ENDPOINT.home, 5000, {label: "Home router"}), item(ENDPOINT.laptop, 3000, {label: "Laptop"})]
      : by === "client"
        ? [item(CLIENT.phone, 900, {label: "Phone", endpoint_id: ENDPOINT.home}), item(undefined, 100, {other: true})]
        : by === "category"
          ? [item("14", 400, {group: "security"}), item("17", 3000, {group: "content"}), item("1", 2000, {group: "content"}), item("0", 100, {group: "uncategorized"})]
          : by === "filter"
            ? [item(FILTER_KEY, 700, {label: "Malware"})]
            : by === "service"
              ? [item("service:7", 300, {label: "Example Video"})]
              : by === "rule"
                ? [item(`rule:${"a".repeat(32)}`, 50, {label: "my.rule"})]
                : by === "domain"
                  ? [item("ads.example.test", 600), item(undefined, 90, {other: true})]
                  : by === "source_country"
                    ? [item("IR", 8000), item("DE", 1500), item("", 50)]
                    : by === "destination_country"
                      ? [item("US", 6000), item("DE", 2000)]
                      : [item("13335", 2000), item("15169", 1000)];
  return {range: RANGE, items, rest: 0, total: 10_000, coverage: WHOLE, ...over};
}

export const statusFixture = (over: Partial<Status> = {}): Status => ({
  state: "ok",
  newest_ts: RANGE.to,
  retention: {raw_days: 30, aggregate_months: 12},
  floors: {endpoints: []},
  levels: {none: 0, some: 0, full: 2},
  realtime: {used: 0, max: 5},
  ...over,
});

export type Scenario = {
  status?: Status;
  summary?: Summary | MockReply;
  series?: Series | MockReply;
  top?: (by: string, call: MockCall) => Top | MockReply;
};

const isReply = (v: unknown): v is MockReply => typeof v === "object" && v !== null && ("status" in v || "body" in v) && !("range" in v);

/** The handlers of the analytics routes. A scenario can answer a widget with an error (`{status, body}`), and the rest carry on. */
export function analyticsHandlers(s: Scenario = {}): Partial<Record<MockKey, MockHandler>> {
  const reply = (v: unknown): MockReply => (isReply(v) ? v : {body: v});
  return {
    "GET /analytics/status": () => reply(s.status ?? statusFixture()),
    "GET /analytics/summary": () => reply(s.summary ?? summaryFixture()),
    "GET /analytics/series": () => reply(s.series ?? seriesFixture()),
    "GET /analytics/top": (call) => reply(s.top ? s.top(call.query.get("by") ?? "", call) : topFixture(call.query.get("by") ?? "")),
  };
}

export const unavailable = (): MockReply => ({status: 503, body: errorBody("analytics_unavailable"), headers: {"Retry-After": "15"}});
export const tooHeavy = (): MockReply => ({status: 503, body: errorBody("analytics_too_heavy")});

export const statisticsPath = (lang: Lang, query = "") => `/${lang}/analytics/statistics${query}`;

export async function openStatistics(...[context, baseURL, options = {}]: [Parameters<typeof openProfiles>[0], Parameters<typeof openProfiles>[1], {scenario?: Scenario; theme?: "light" | "dark"}?]) {
  return openProfiles(context, baseURL, {handlers: analyticsHandlers(options.scenario), ...(options.theme ? {theme: options.theme} : {})});
}

const MESSAGES = {fa: faAnalytics, en: enAnalytics} as const;

/** The text of `analytics.<path>` in one language, with `{name}` arguments and `{n, plural, one {..} other {..}}` filled in. */
export function analyticsText(lang: Lang, path: string, values: Record<string, string | number> = {}): string {
  let node: unknown = MESSAGES[lang];
  for (const part of path.split(".")) node = (node as Record<string, unknown> | undefined)?.[part];
  if (typeof node !== "string") throw new Error(`analytics.${path} is not a message in ${lang}`);
  return node
    .replace(/\{(\w+), plural, one \{([^}]*)\} other \{([^}]*)\}\}/g, (_, key: string, one: string, other: string) => (Number(values[key]) === 1 ? one : other).replace("#", new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US").format(Number(values[key]))))
    .replace(/\{(\w+)(?:,\s*\w+)?\}/g, (_, key: string) => String(values[key] ?? ""));
}

/** The calls to one of the analytics routes, in order. */
export const analyticsCalls = (calls: MockCall[], route: "summary" | "series" | "top" | "status") => calls.filter((c) => c.method === "GET" && c.path === `/analytics/${route}`);

export const lastQuery = (calls: MockCall[], route: "summary" | "series" | "top", by?: string) => analyticsCalls(calls, route).filter((c) => !by || c.query.get("by") === by).at(-1)?.query;

export const card = (page: Page, testId: string) => page.getByTestId(testId);

/** The range menu's button (its name is the label and the chosen value, so it is matched by the label). */
export const rangeButton = (page: Page, lang: Lang) => page.getByTestId("stats-toolbar").getByRole("button", {name: new RegExp(analyticsText(lang, "stats.toolbar.range"))});
export const profileButton = (page: Page, lang: Lang) => page.getByTestId("stats-toolbar").getByRole("button", {name: new RegExp(analyticsText(lang, "stats.toolbar.profile"))});

/** A number as the page writes it: Persian digits in `fa`. */
export const nf = (lang: Lang, n: number) => new Intl.NumberFormat(lang === "fa" ? "fa-IR" : "en-US").format(n);
