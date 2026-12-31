import {
  LOG_ACTIONS,
  LOG_FILTER_MAX,
  LOG_PAGE_SIZES,
  LOG_PROTOCOLS,
  LOG_RCODES,
  NO_LOG_FILTERS,
  type AnalyticsLogRow,
  type LogFilterValues,
  type LogPageSize,
} from "@ctrlz/api-client/hooks/analyticsLogs.ts";

import {isCut} from "../domaintest/domainTestModel.ts";
import {customProblem, type Window} from "../statsModel.ts";

// The state and the reading of rows of the Activity Log page that are not React (spec p5-analytics 8.7). Every rule here is a plain test: the
// ranges and which of them the raw retention allows, the page's address (a search text and a domain are never in it, 8.1), the words a row's
// decision is told in, the names the page gives record types and response codes, the domains a selection makes, the offers of Edit log entry,
// and the list that Real-Time keeps.

// ---- Range ------------------------------------------------------------------------------------------------------------------

export const LOG_RANGE_IDS = ["realtime", "1h", "24h", "7d", "30d"] as const;
export type LogRangeId = (typeof LOG_RANGE_IDS)[number];
export type LogRangeChoice = LogRangeId | "custom";

const DAY = 86_400;

/** How long a preset looks back, in seconds. */
export const LOG_RANGE_SECONDS: Record<Exclude<LogRangeId, "realtime">, number> = {"1h": 3600, "24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY};

/**
 * How far inside the raw retention a window must start. The API refuses a start before `now - raw_days` by its own clock, and a window is
 * anchored at the minute the person chose it and kept until Reload, so a window that starts exactly at the limit is already past it by the
 * time the request arrives (and a view that is held open for a few minutes more so). An hour is far more than a clock's skew or a latency.
 */
export const RAW_EDGE_SECONDS = 3600;

export const isLogRangeId = (value: unknown): value is LogRangeId => typeof value === "string" && (LOG_RANGE_IDS as readonly string[]).includes(value);

/**
 * A range that starts before the raw retention, or within RAW_EDGE_SECONDS of it, is disabled (T-298): the API answers 422 to it, so Last
 * week is not offered to an account that keeps 7 days. Real-Time reads no past, so nothing disables it. Unknown retention disables none.
 */
export function logRangeDisabled(id: LogRangeId, rawDays: number | undefined): boolean {
  return id !== "realtime" && rawDays !== undefined && LOG_RANGE_SECONDS[id] + RAW_EDGE_SECONDS > rawDays * DAY;
}

/** The window of a preset that ends at `nowSec`. */
export const logPresetWindow = (id: Exclude<LogRangeId, "realtime">, nowSec: number): Window => ({from: nowSec - LOG_RANGE_SECONDS[id], to: nowSec});

/** The earliest instant a window may start at and still be answered, or undefined when the retention is not known. */
export const rawStart = (nowSec: number, rawDays: number | undefined): number | undefined => (rawDays === undefined ? undefined : nowSec - rawDays * DAY + RAW_EDGE_SECONDS);

/** Why a custom window cannot be asked for: the order, the future, the 366 days of the API, or a start before the raw retention. */
export function logCustomProblem(w: Window, nowSec: number, rawDays: number | undefined): "order" | "future" | "long" | "raw" | null {
  const problem = customProblem(w, nowSec);
  if (problem) return problem;
  const floor = rawStart(nowSec, rawDays);
  return floor !== undefined && w.from < floor ? "raw" : null;
}

// ---- Filters and the address ------------------------------------------------------------------------------------------------

export type LogView = {
  range: LogRangeChoice;
  custom: Window | null;
  filters: LogFilterValues;
  limit: LogPageSize;
};

export const DEFAULT_LOG_RANGE: LogRangeId = "1h";
export const DEFAULT_LOG_LIMIT: LogPageSize = 25;

/** The kinds of filter in the order the menus are shown. */
export const FILTER_KINDS = ["endpoint", "client", "action", "protocol", "rcode", "qtype", "filter", "service", "location"] as const;
export type FilterKind = (typeof FILTER_KINDS)[number];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const only = <T extends string>(values: readonly string[], allowed: readonly T[]): T[] => values.filter((v): v is T => (allowed as readonly string[]).includes(v));
const numbers = (values: readonly string[], max: number): number[] => values.filter((v) => /^\d{1,10}$/.test(v) && Number(v) <= max).map(Number);
const split = (value: string | null): string[] => (value ? [...new Set(value.split(","))].filter(Boolean).slice(0, LOG_FILTER_MAX) : []);

const PARAMS: Record<FilterKind, string> = {
  endpoint: "endpoint",
  client: "client",
  action: "action",
  protocol: "protocol",
  rcode: "rcode",
  qtype: "qtype",
  filter: "filter",
  service: "service",
  location: "location",
};

/** The parameters the page owns. A dialog's parameter and anything else in the address are never touched, and the search text is not one of them. */
export const LOG_URL_PARAMS = ["range", "from", "to", "limit", ...Object.values(PARAMS)] as const;

/** What a link says. Anything that is not valid is left out, so a hand-made link cannot put a value in a request that the API would refuse. */
export function parseLogUrl(params: {get(name: string): string | null}): LogView {
  const rangeParam = params.get("range");
  let range: LogRangeChoice = isLogRangeId(rangeParam) ? rangeParam : DEFAULT_LOG_RANGE;
  let custom: Window | null = null;
  if (rangeParam === "custom") {
    const from = Number(params.get("from"));
    const to = Number(params.get("to"));
    if (Number.isInteger(from) && Number.isInteger(to) && from > 0 && to > from && to - from <= 366 * DAY) {
      range = "custom";
      custom = {from, to};
    }
  }
  const limit = Number(params.get("limit"));
  const endpoint = split(params.get(PARAMS.endpoint)).filter((v) => UUID.test(v));
  return {
    range,
    custom,
    limit: (LOG_PAGE_SIZES as readonly number[]).includes(limit) ? (limit as LogPageSize) : DEFAULT_LOG_LIMIT,
    filters: {
      ...NO_LOG_FILTERS,
      endpoint,
      // A client has no meaning without its Endpoint, and with several of them the API would not take it.
      client: endpoint.length === 1 ? split(params.get(PARAMS.client)).filter((v) => UUID.test(v)) : [],
      action: only(split(params.get(PARAMS.action)), LOG_ACTIONS),
      protocol: only(split(params.get(PARAMS.protocol)), LOG_PROTOCOLS),
      rcode: only(split(params.get(PARAMS.rcode)), LOG_RCODES),
      qtype: numbers(split(params.get(PARAMS.qtype)), 65535),
      filter: numbers(split(params.get(PARAMS.filter)), 65535),
      service: numbers(split(params.get(PARAMS.service)), 4294967295),
      location: numbers(split(params.get(PARAMS.location)), 65535),
    },
  };
}

/** The parameters to write: a value, or null to remove one. The default range and page size are not written, so a plain link stays plain. */
export function logUrlParams(view: LogView): Record<(typeof LOG_URL_PARAMS)[number], string | null> {
  const out = Object.fromEntries(LOG_URL_PARAMS.map((p) => [p, null])) as Record<(typeof LOG_URL_PARAMS)[number], string | null>;
  if (view.range === "custom" && view.custom) {
    out.range = "custom";
    out.from = String(view.custom.from);
    out.to = String(view.custom.to);
  } else if (view.range !== DEFAULT_LOG_RANGE && view.range !== "custom") {
    out.range = view.range;
  }
  if (view.limit !== DEFAULT_LOG_LIMIT) out.limit = String(view.limit);
  for (const kind of FILTER_KINDS) {
    const values = view.filters[kind];
    out[PARAMS[kind]] = values.length > 0 ? values.join(",") : null;
  }
  return out;
}

export const countFilters = (filters: LogFilterValues): number => FILTER_KINDS.reduce((n, kind) => n + filters[kind].length, 0);

/**
 * What the page's Clear may erase (spec p5-analytics 7.2): the whole account when nothing narrows the list, or the one Endpoint the filter names.
 * The route clears an Endpoint or the account and nothing smaller, so any other filter or a search text would make the button promise less than
 * it does, and then Clear is disabled and says why.
 */
export type ClearTarget = {kind: "account"} | {kind: "endpoint"; id: string} | {kind: "blocked"};

export function clearTarget(filters: LogFilterValues, search: string): ClearTarget {
  const narrowed = FILTER_KINDS.some((kind) => kind !== "endpoint" && filters[kind].length > 0) || filters.profile.length > 0 || search.trim() !== "";
  if (narrowed || filters.endpoint.length > 1) return {kind: "blocked"};
  const [id] = filters.endpoint;
  return id === undefined ? {kind: "account"} : {kind: "endpoint", id};
}

/** One value on or off in a filter, never above the 20 the route takes. A change of Endpoint drops the clients of the old one. */
export function toggleFilter(filters: LogFilterValues, kind: FilterKind, value: string | number, on: boolean): LogFilterValues {
  const current = filters[kind] as readonly (string | number)[];
  const next = on ? (current.includes(value) ? current : [...current, value].slice(0, LOG_FILTER_MAX)) : current.filter((v) => v !== value);
  const changed = {...filters, [kind]: next} as LogFilterValues;
  return kind === "endpoint" && next.length !== 1 ? {...changed, client: []} : changed;
}

export function setFilter(filters: LogFilterValues, kind: FilterKind, values: readonly (string | number)[]): LogFilterValues {
  const changed = {...filters, [kind]: values.slice(0, LOG_FILTER_MAX)} as LogFilterValues;
  return kind === "endpoint" && values.length !== 1 ? {...changed, client: []} : changed;
}

// ---- Record types and response codes ----------------------------------------------------------------------------------------

/** The record types the RTYPE menu offers, with their numbers. A row of another type shows its number. */
export const QTYPES: readonly {id: number; name: string}[] = [
  {id: 1, name: "A"},
  {id: 28, name: "AAAA"},
  {id: 5, name: "CNAME"},
  {id: 65, name: "HTTPS"},
  {id: 64, name: "SVCB"},
  {id: 15, name: "MX"},
  {id: 2, name: "NS"},
  {id: 12, name: "PTR"},
  {id: 6, name: "SOA"},
  {id: 33, name: "SRV"},
  {id: 16, name: "TXT"},
  {id: 257, name: "CAA"},
  {id: 43, name: "DS"},
  {id: 48, name: "DNSKEY"},
  {id: 255, name: "ANY"},
];

export const qtypeName = (id: number): string => QTYPES.find((q) => q.id === id)?.name ?? `TYPE${id}`;

/** Domain Test and its "Test now" cover A and AAAA only (10.1). */
export const isTestableType = (qtype: number): boolean => qtype === 1 || qtype === 28;

const RCODE_NAMES: Record<number, string> = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"};
export const rcodeName = (code: number): string => RCODE_NAMES[code] ?? `RCODE${code}`;

// ---- A row -------------------------------------------------------------------------------------------------------------------

export type RowAction = "block" | "bypass" | "redirect" | "cut" | "none";
/**
 * What the row says was done. A query of a cut Endpoint is recorded with Bypass, because a row must have an action, and reference
 * `degraded` (p5 3.1): the cut is read first, or the row would say the query went through.
 */
export const actionOf = (row: AnalyticsLogRow): RowAction => {
  if (isCut(row.ref_kind, row.rcode)) return "cut";
  return row.action === "block" || row.action === "bypass" || row.action === "redirect" ? row.action : "none";
};

export type Reason = {kind: "rule" | "service" | "filter" | "geo" | "default" | "system" | "soft_disabled" | "exfiltration" | "degraded" | "cut" | "none"; name?: string};

/**
 * Who decided, in the words of the row (8.7): the rule, service or filter by its name, or Default, System, Soft disabled. A Geo rule is a stage of its
 * own. The name is what the server resolved from the tenant's own rows or the catalogue; a missing one is told by the kind alone.
 */
export function reasonOf(row: AnalyticsLogRow): Reason {
  const name = row.reason_name || undefined;
  // "Degraded mode" is the unfiltered answer of an earlier node; a cut row says why it got no answer.
  if (isCut(row.ref_kind, row.rcode)) return {kind: "cut"};
  if (row.decision_stage === "soft_disabled") return {kind: "soft_disabled"};
  if (row.decision_stage === "geo") return {kind: "geo", name};
  switch (row.ref_kind) {
    case "rule":
    case "service":
    case "filter":
      return {kind: row.ref_kind, name};
    case "exfiltration":
    case "degraded":
    case "system":
    case "default":
      return {kind: row.ref_kind};
  }
  if (row.decision_stage === "default" || row.decision_stage === "system") return {kind: row.decision_stage};
  return {kind: "none"};
}

/** The id of the custom rule that decided a row, as the Rules list knows it (`rule:<32 hex>` becomes the id with its dashes), or null. */
export function ruleIdOf(row: AnalyticsLogRow): string | null {
  const m = /^rule:([0-9a-f]{8})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{12})$/.exec(row.decision_ref);
  return m ? m.slice(1).join("-") : null;
}

/** The numeric stage of the feedback context (`FeedbackContext.stage`, 0 to 99): the order of the ClickHouse enum of 3.5. */
export const STAGE_NUMBER: Record<string, number> = {rule: 1, geo: 2, service: 3, filter: 4, default: 5, system: 6, soft_disabled: 7};

/** The reference of the feedback context (`^[a-z0-9:_-]+$`, 64 characters), or undefined when the row's reference does not fit. */
export const feedbackRef = (row: AnalyticsLogRow): string | undefined => (row.decision_ref !== "" && /^[a-z0-9:_-]{1,64}$/.test(row.decision_ref) ? row.decision_ref : undefined);

/** The domain of a row fits the feedback schema (`^[a-z0-9_.-]+$`, 253), which a name with an escaped byte does not. */
export const feedbackDomain = (row: AnalyticsLogRow): string | undefined => (/^[a-z0-9_.-]{1,253}$/.test(row.qname) ? row.qname : undefined);

/** The kind of Report a row can send: a false positive on a blocked row, a false negative on a bypassed one, none on the rest (8.7). */
export const reportKindOf = (row: AnalyticsLogRow): "false_positive" | "false_negative" | null => {
  const action = actionOf(row);
  return action === "block" ? "false_positive" : action === "bypass" ? "false_negative" : null;
};

/** One row as a line of text for Copy: time, action, type, name, Endpoint. Tab separated, so a spreadsheet takes it in columns. */
export const rowLine = (row: AnalyticsLogRow, time: string): string =>
  [time, actionOf(row), qtypeName(row.qtype), row.qname, row.endpoint_name ?? ""].join("\t");

// ---- Selection -----------------------------------------------------------------------------------------------------------------

/** The most domains one Create rule takes (the rule route's own limit is 100 a request, P2). */
export const MAX_RULE_DOMAINS = 100;

/** The distinct names of rows, in the order they first appear, and how many more there were above the limit. */
export function distinctDomains(rows: readonly AnalyticsLogRow[], max = MAX_RULE_DOMAINS): {domains: string[]; over: number} {
  const seen = new Set<string>();
  for (const row of rows) if (row.qname !== "") seen.add(row.qname);
  const all = [...seen];
  return {domains: all.slice(0, max), over: Math.max(0, all.length - max)};
}

/** A name a rule can be made for: the pattern grammar of P2 takes a plain letter, digit, hyphen, underscore and dot name, so a name with an escaped byte is left out. */
export const isRuleName = (name: string): boolean => /^[a-z0-9_.-]{1,253}$/.test(name) && !name.startsWith(".") && !name.endsWith(".");

export function ruleDomains(rows: readonly AnalyticsLogRow[]): {domains: string[]; over: number; skipped: number} {
  const usable = rows.filter((r) => isRuleName(r.qname));
  const {domains, over} = distinctDomains(usable);
  return {domains, over, skipped: new Set(rows.map((r) => r.qname)).size - new Set(usable.map((r) => r.qname)).size};
}

/**
 * What Edit log entry offers for a name (T-302): the name itself, a wildcard over its parent (`*.parent`) and the parent. A name with no
 * parent worth a rule (the parent would be one label, a top-level name) offers the name only.
 */
export function entryOffers(name: string): {id: "name" | "wildcard" | "parent"; pattern: string}[] {
  const labels = name.split(".");
  const out: {id: "name" | "wildcard" | "parent"; pattern: string}[] = [{id: "name", pattern: name}];
  if (labels.length >= 3) {
    const parent = labels.slice(1).join(".");
    out.push({id: "wildcard", pattern: `*.${parent}`}, {id: "parent", pattern: parent});
  }
  return out;
}

// ---- Real-Time -----------------------------------------------------------------------------------------------------------------

/** At most this many rows stay on the page while a stream runs (8.7). */
export const REALTIME_KEEP = 500;

/**
 * New rows at the top. The server sends them oldest first, so the newest ends up first. A row that is already on the page (a resume that
 * repeats the last block) is not added again, and the list is cut at the limit from the bottom.
 */
export function mergeLive(current: readonly AnalyticsLogRow[], incoming: readonly AnalyticsLogRow[], keep = REALTIME_KEEP): AnalyticsLogRow[] {
  if (incoming.length === 0) return current as AnalyticsLogRow[];
  const known = new Set(current.map((r) => r.row_id));
  const fresh: AnalyticsLogRow[] = [];
  for (const row of incoming) {
    if (known.has(row.row_id)) continue;
    known.add(row.row_id);
    fresh.push(row);
  }
  return [...fresh.reverse(), ...current].slice(0, keep);
}

// ---- Cut days ---------------------------------------------------------------------------------------------------------------

/** `log_rows` of `GET /analytics/status`: the account's daily ceiling for each node and the days it cut, newest first (p5-analytics 5.6). */
export type LogRows = {max: number; cuts: readonly {day: number; reason: "plan" | "disk"}[]};

/** What the page says above the list: the plan keeps no log, or a day of the shown rows was cut. */
export type LogCutNotice = {kind: "none"} | {kind: "plan"; day: number; resumesAt: number | undefined} | {kind: "disk"; day: number};

/**
 * The one notice of the cut days. It names the newest UTC day the shown rows touch; Real-Time shows today's. `day` and `resumesAt` are Unix
 * seconds. The plan's text wins over the disk's on a day with both, because it is the one the person can act on. `resumesAt` is when the
 * plan's count of today starts over, set for a cut of today by the plan only: nobody knows when a full disk has room again, and an old day
 * is over. It is not the earliest time rows are kept again, so the page must not say so: a raised limit acts within half a minute, and a
 * cut by one Endpoint's share of long names leaves the other rows in the log.
 */
export function logCutNotice(logRows: LogRows | undefined, shown: Window | "live" | null, nowSec: number): LogCutNotice | null {
  if (!logRows) return null;
  if (logRows.max === 0) return {kind: "none"};
  if (!shown) return null;
  const today = nowSec - (nowSec % DAY);
  const {from, to} = shown === "live" ? {from: today, to: nowSec + 1} : shown;
  const touched = logRows.cuts.filter((c) => c.day < to && c.day + DAY > from);
  if (touched.length === 0) return null;
  const day = Math.max(...touched.map((c) => c.day));
  if (!touched.some((c) => c.day === day && c.reason === "plan")) return {kind: "disk", day};
  return {kind: "plan", day, resumesAt: day === today ? day + DAY : undefined};
}
