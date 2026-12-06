import type {components} from "@ctrlz/api-client/generated/panel.d.ts";
import {errorBody} from "@ctrlz/api-client/testing/fixtures.ts";
import type {MockCall, MockHandler, MockKey, MockReply} from "@ctrlz/api-client/testing/mock.ts";
import {uid} from "@ctrlz/api-client/testing/screenFixtures.ts";

import {ENDPOINT} from "./endpoints-support.ts";
import {PROFILE, openProfiles, type Lang} from "./profiles-support.ts";
import {analyticsText, statusFixture, WHOLE} from "./statistics-support.ts";

// What the Activity Log spec shares (spec p5-analytics 8.7, 11.7), in mock mode: log rows for one fixed period, the handlers of the three log
// routes (a page by cursor, the CSV, the event stream) and of the catalogue lists that carry wire ids, and the page's own words.

export type LogRow = components["schemas"]["AnalyticsLogRow"];
export type LogPage = components["schemas"]["AnalyticsLogPage"];
export {analyticsText, statusFixture};

export const CLIENT = {phone: uid("cl", 1)} as const;
export const RULE_HEX = "a".repeat(32);
export const RULE_ID = `${"a".repeat(8)}-${"a".repeat(4)}-${"a".repeat(4)}-${"a".repeat(4)}-${"a".repeat(12)}`;
const NOW = 1_700_000_000;

/** A row. `i` makes the id and the time; everything else is a plain A query that a custom rule of the profile Home blocked. */
export function logRow(i: number, over: Partial<LogRow> = {}): LogRow {
  return {
    ts: NOW - i * 30,
    row_id: String(1000 + i),
    endpoint_id: ENDPOINT.home,
    endpoint_name: "Home router",
    client_id: CLIENT.phone,
    client_label: "phone",
    profile_id: PROFILE.home,
    profile_name: "Home",
    qname: `site${i}.example.test`,
    qtype: 1,
    rcode: 0,
    action: "block",
    decision_stage: "rule",
    ref_kind: "rule",
    decision_ref: `rule:${RULE_HEX}`,
    reason_name: "ads.rule",
    location: 0,
    protocol: "doh",
    source_ip: "203.0.113.7",
    source_country: "IR",
    source_asn: 44244,
    answer_country: "DE",
    asn: 24940,
    cname_chain: [],
    config_seq: 12,
    catalog_version: 3,
    traffic_cat: 17,
    latency_us: 1800,
    ...over,
  };
}

/** The rows of the standard scenario: each one shows a different part of the row. */
export const ROWS: LogRow[] = [
  logRow(0),
  logRow(1, {action: "bypass", decision_stage: "filter", ref_kind: "filter", decision_ref: "filter:12", reason_name: "Malware", qname: "cdn.example.test", cname_chain: ["edge.cdn.example.test"], protocol: "udp", traffic_cat: 0}),
  logRow(2, {action: "redirect", decision_stage: "service", ref_kind: "service", decision_ref: "service:7", reason_name: "Example Video", qname: "video.example.test", qtype: 28, protocol: "dot"}),
  logRow(3, {action: "none", decision_stage: "default", ref_kind: "default", decision_ref: "default", reason_name: undefined, qname: "plain.example.test", rcode: 3, qtype: 16, protocol: "tcp", answer_country: ""}),
  logRow(4, {decision_stage: "soft_disabled", ref_kind: "system", decision_ref: "system", reason_name: undefined, qname: "soft.example.test", profile_deleted: true, profile_id: PROFILE.unknown}),
  logRow(5, {qname: "www.shop.example.test", ref_kind: "service", decision_stage: "service", decision_ref: "service:9", reason_name: "Example Shop"}),
];

export const logPage = (rows: LogRow[], next?: string): LogPage => ({rows, ...(next ? {next_cursor: next} : {}), coverage: WHOLE});

export type Scenario = {
  /** The pages by cursor: the first is `pages[0]`, and each one names the cursor of the next. */
  pages?: LogRow[][];
  logs?: (call: MockCall) => LogPage | MockReply;
  status?: ReturnType<typeof statusFixture>;
  /** The event stream: one answer each call, the last one repeated. */
  streams?: string[] | ((call: MockCall) => MockReply);
  exportReply?: MockReply;
};

const isReply = (v: unknown): v is MockReply => typeof v === "object" && v !== null && ("status" in v || "body" in v || "text" in v) && !("rows" in v);

export const sse = (events: {event: string; data: unknown; id?: string}[]): string => events.map((e) => `event: ${e.event}\n${e.id ? `id: ${e.id}\n` : ""}data: ${JSON.stringify(e.data)}\n\n`).join("");

export const unavailable = (): MockReply => ({status: 503, body: errorBody("analytics_unavailable"), headers: {"Retry-After": "15"}});

export function logHandlers(s: Scenario = {}): Partial<Record<MockKey, MockHandler>> {
  const pages = s.pages ?? [ROWS];
  let streamCall = 0;
  return {
    "GET /analytics/status": () => ({body: s.status ?? statusFixture()}),
    "GET /analytics/logs": (call) => {
      if (s.logs) {
        const out = s.logs(call);
        return isReply(out) ? out : {body: out};
      }
      const cursor = call.query.get("cursor");
      const index = cursor ? Number(cursor.replace("p", "")) : 0;
      return {body: logPage(pages[index] ?? [], index + 1 < pages.length ? `p${index + 1}` : undefined)};
    },
    "GET /analytics/logs/export": () => s.exportReply ?? {text: "﻿time,domain\r\n2026-12-04T09:00:00+03:30,site0.example.test\r\n", contentType: "text/csv; charset=utf-8", headers: {"X-Ctrlz-Truncated": "0"}},
    "GET /analytics/logs/stream": (call) => {
      if (typeof s.streams === "function") return s.streams(call);
      const list = s.streams ?? [sse([{event: "rows", id: "5.1004", data: {rows: [logRow(10, {qname: "live1.example.test"}), logRow(11, {qname: "live2.example.test"})]}}, {event: "end", data: {reason: "session"}}])];
      const text = list[Math.min(streamCall, list.length - 1)]!;
      streamCall += 1;
      return {text, contentType: "text/event-stream", headers: {"X-Accel-Buffering": "no"}};
    },
    "GET /catalog/filters": () => ({
      body: {
        filters: [
          {id: "malware", wire_id: 12, kind: "native", name_fa: "بدافزار", name_en: "Malware", state: "available", modes: []},
          {id: "adult", wire_id: 3, kind: "native", name_fa: "بزرگسال", name_en: "Adult", state: "available", modes: [{mode: "relaxed", default: true}, {mode: "strict", default: false}]},
        ],
      },
    }),
    "GET /catalog/services": () => ({
      body: {
        categories: [{id: "video", name_fa: "ویدیو", name_en: "Video"}],
        services: [{slug: "example-video", wire_id: 7, category_id: "video", name_fa: "ویدیوی نمونه", name_en: "Example Video", risk_flag: false, redirect_allowed: true, region_limited: false, state: "available"}],
      },
    }),
  };
}

export const activityPath = (lang: Lang, query = "") => `/${lang}/analytics/activity-log${query}`;

export async function openActivity(...[context, baseURL, options = {}]: [Parameters<typeof openProfiles>[0], Parameters<typeof openProfiles>[1], {scenario?: Scenario; theme?: "light" | "dark"; handlers?: Partial<Record<MockKey, MockHandler>>}?]) {
  return openProfiles(context, baseURL, {handlers: {...logHandlers(options.scenario), ...options.handlers}, ...(options.theme ? {theme: options.theme} : {})});
}

/** The calls to one of the log routes, in order. */
export const logCalls = (calls: MockCall[], route: "logs" | "logs/export" | "logs/stream") => calls.filter((c) => c.method === "GET" && c.path === `/analytics/${route}`);
export const lastLog = (calls: MockCall[], route: "logs" | "logs/export" | "logs/stream" = "logs") => logCalls(calls, route).at(-1);

export const text = (lang: Lang, path: string, values: Record<string, string | number> = {}) => analyticsText(lang, `log.${path}`, values);
