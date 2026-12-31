import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {NO_LOG_FILTERS} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {describe, expect, it} from "vitest";

import {
  actionOf,
  clearTarget,
  countFilters,
  distinctDomains,
  entryOffers,
  feedbackDomain,
  feedbackRef,
  isRuleName,
  isTestableType,
  logCustomProblem,
  logCutNotice,
  logRangeDisabled,
  logUrlParams,
  mergeLive,
  parseLogUrl,
  qtypeName,
  RAW_EDGE_SECONDS,
  rcodeName,
  reasonOf,
  reportKindOf,
  rowLine,
  ruleDomains,
  ruleIdOf,
  setFilter,
  toggleFilter,
} from "./logModel.ts";

const EP = "11111111-2222-4333-8444-555555555555";
const CL = "66666666-7777-4888-8999-aaaaaaaaaaaa";

const row = (over: Partial<AnalyticsLogRow> = {}): AnalyticsLogRow => ({
  ts: 1_700_000_000,
  row_id: "1",
  endpoint_id: EP,
  client_id: CL,
  qname: "a.example.test",
  qtype: 1,
  rcode: 0,
  action: "block",
  decision_stage: "rule",
  ref_kind: "rule",
  decision_ref: `rule:${"b".repeat(32)}`,
  location: 0,
  protocol: "doh",
  source_ip: "203.0.113.1",
  source_country: "IR",
  source_asn: 1,
  answer_country: "DE",
  asn: 2,
  cname_chain: [],
  config_seq: 1,
  catalog_version: 1,
  traffic_cat: 0,
  latency_us: 100,
  ...over,
});

const params = (query: string) => new URLSearchParams(query);

describe("ranges", () => {
  it("disables a preset that starts before the raw retention, and never Real-Time", () => {
    expect(logRangeDisabled("30d", 7)).toBe(true);
    expect(logRangeDisabled("7d", 8)).toBe(false);
    expect(logRangeDisabled("24h", 2)).toBe(false);
    expect(logRangeDisabled("1h", 1)).toBe(false);
    expect(logRangeDisabled("realtime", 1)).toBe(false);
    expect(logRangeDisabled("30d", undefined)).toBe(false);
  });

  it("disables a preset that starts at the retention limit, because the API answers it 422 (C12-r1-1)", () => {
    // The window is anchored before the request is made, so its start is always a little before the server's limit.
    expect(logRangeDisabled("7d", 7)).toBe(true);
    expect(logRangeDisabled("24h", 1)).toBe(true);
    expect(logRangeDisabled("30d", 30)).toBe(true);
    expect(logRangeDisabled("30d", 31)).toBe(false);
  });

  it("refuses a custom window that starts before the raw log, as well as the order, the future and the length", () => {
    const now = 1_700_000_000;
    expect(logCustomProblem({from: now - 3 * 86_400, to: now - 86_400}, now, 7)).toBeNull();
    expect(logCustomProblem({from: now - 10 * 86_400, to: now - 86_400}, now, 7)).toBe("raw");
    // A start at the limit is judged by the API with a later clock: the same margin as the presets.
    expect(logCustomProblem({from: now - 7 * 86_400, to: now - 86_400}, now, 7)).toBe("raw");
    expect(logCustomProblem({from: now - 7 * 86_400 + RAW_EDGE_SECONDS, to: now - 86_400}, now, 7)).toBeNull();
    expect(logCustomProblem({from: now, to: now - 5}, now, 7)).toBe("order");
    expect(logCustomProblem({from: now - 100, to: now + 3600}, now, 7)).toBe("future");
  });
});

describe("the address", () => {
  it("starts at the last hour and keeps what a link says, without a search text", () => {
    expect(parseLogUrl(params("")).range).toBe("1h");
    const view = parseLogUrl(params(`range=7d&limit=50&endpoint=${EP}&client=${CL}&action=block,bypass,bogus&protocol=doh&rcode=NXDOMAIN&qtype=1,28&filter=12&service=7&location=3&q=secret.example`));
    expect(view.range).toBe("7d");
    expect(view.limit).toBe(50);
    expect(view.filters).toMatchObject({endpoint: [EP], client: [CL], action: ["block", "bypass"], protocol: ["doh"], rcode: ["NXDOMAIN"], qtype: [1, 28], filter: [12], service: [7], location: [3]});
    // The search text has no parameter at all, so nothing can carry it into the page or out of it.
    expect(JSON.stringify(logUrlParams(view))).not.toContain("secret");
  });

  it("drops a client that has no single Endpoint, a bad id and a bad number", () => {
    expect(parseLogUrl(params(`client=${CL}`)).filters.client).toEqual([]);
    expect(parseLogUrl(params(`endpoint=${EP},${CL}&client=${CL}`)).filters.client).toEqual([]);
    expect(parseLogUrl(params("endpoint=nope&qtype=70000&filter=-1")).filters).toMatchObject({endpoint: [], qtype: [], filter: []});
  });

  it("reads a custom window, and refuses one that is not valid", () => {
    expect(parseLogUrl(params("range=custom&from=100&to=200"))).toMatchObject({range: "custom", custom: {from: 100, to: 200}});
    expect(parseLogUrl(params("range=custom&from=200&to=100")).range).toBe("1h");
    expect(parseLogUrl(params("range=custom&from=1&to=999999999")).range).toBe("1h");
  });

  it("writes only what differs from the defaults", () => {
    const plain = logUrlParams({range: "1h", custom: null, filters: NO_LOG_FILTERS, limit: 25});
    expect(Object.values(plain).every((v) => v === null)).toBe(true);
    const some = logUrlParams({range: "realtime", custom: null, filters: {...NO_LOG_FILTERS, qtype: [1, 28], endpoint: [EP]}, limit: 100});
    expect(some).toMatchObject({range: "realtime", limit: "100", qtype: "1,28", endpoint: EP});
  });
});

describe("filters", () => {
  it("toggles one value, never above 20, and drops the clients when the Endpoint changes", () => {
    let f = toggleFilter(NO_LOG_FILTERS, "endpoint", EP, true);
    f = toggleFilter(f, "client", CL, true);
    expect(f.client).toEqual([CL]);
    f = toggleFilter(f, "endpoint", "other", true);
    expect(f.client).toEqual([]);
    const many = Array.from({length: 30}, (_, i) => i);
    expect(setFilter(NO_LOG_FILTERS, "qtype", many).qtype).toHaveLength(20);
    expect(countFilters(toggleFilter(NO_LOG_FILTERS, "action", "block", true))).toBe(1);
    expect(toggleFilter(f, "endpoint", "other", false).endpoint).toEqual([EP]);
  });
});

describe("Clear", () => {
  it("clears the account, or the one Endpoint the filter names, and nothing narrower", () => {
    expect(clearTarget(NO_LOG_FILTERS, "")).toEqual({kind: "account"});
    expect(clearTarget(NO_LOG_FILTERS, "   ")).toEqual({kind: "account"});
    expect(clearTarget(toggleFilter(NO_LOG_FILTERS, "endpoint", EP, true), "")).toEqual({kind: "endpoint", id: EP});
  });

  it("is blocked by several Endpoints, any other filter or a search text", () => {
    const one = toggleFilter(NO_LOG_FILTERS, "endpoint", EP, true);
    expect(clearTarget(toggleFilter(one, "endpoint", "other", true), "").kind).toBe("blocked");
    expect(clearTarget(toggleFilter(one, "action", "block", true), "").kind).toBe("blocked");
    expect(clearTarget(toggleFilter(NO_LOG_FILTERS, "service", 7, true), "").kind).toBe("blocked");
    expect(clearTarget({...NO_LOG_FILTERS, profile: ["p"]}, "").kind).toBe("blocked");
    expect(clearTarget(one, "example").kind).toBe("blocked");
  });
});

describe("a row in words", () => {
  it("names the record types and the response codes, and numbers the rest", () => {
    expect(qtypeName(28)).toBe("AAAA");
    expect(qtypeName(999)).toBe("TYPE999");
    expect(rcodeName(3)).toBe("NXDOMAIN");
    expect(rcodeName(11)).toBe("RCODE11");
    expect(isTestableType(1)).toBe(true);
    expect(isTestableType(16)).toBe(false);
  });

  it("tells who decided", () => {
    expect(reasonOf(row({reason_name: "ads"}))).toEqual({kind: "rule", name: "ads"});
    expect(reasonOf(row({decision_stage: "filter", ref_kind: "filter", reason_name: "Malware"}))).toEqual({kind: "filter", name: "Malware"});
    expect(reasonOf(row({decision_stage: "geo", ref_kind: "rule", reason_name: "DE"}))).toEqual({kind: "geo", name: "DE"});
    expect(reasonOf(row({decision_stage: "default", ref_kind: "default", reason_name: undefined}))).toEqual({kind: "default"});
    expect(reasonOf(row({decision_stage: "soft_disabled", ref_kind: "system"}))).toEqual({kind: "soft_disabled"});
    expect(reasonOf(row({decision_stage: "", ref_kind: "none"}))).toEqual({kind: "none"});
    expect(actionOf(row({action: "none"}))).toBe("none");
  });

  it("words a row of a cut Endpoint by its reference, not by the Bypass it has to carry (p4-nodes 7.6a)", () => {
    const cut = row({action: "bypass", rcode: 2, decision_stage: "default", ref_kind: "degraded", decision_ref: "degraded"});
    expect(actionOf(cut)).toBe("cut");
    expect(reasonOf(cut)).toEqual({kind: "cut"});
    // No report: there is no filtering to call wrong.
    expect(reportKindOf(cut)).toBeNull();
    expect(rowLine(cut, "12:00").split("\t")[1]).toBe("cut");
    // An earlier node answered such a query without filtering, under the same reference: that row went through.
    expect(actionOf(row({action: "bypass", rcode: 0, ref_kind: "degraded", decision_ref: "degraded"}))).toBe("bypass");
    expect(reasonOf(row({action: "bypass", rcode: 0, ref_kind: "degraded", decision_ref: "degraded"}))).toEqual({kind: "degraded"});
  });

  it("finds the rule that decided a row by its id", () => {
    expect(ruleIdOf(row({decision_ref: `rule:${"0123456789abcdef".repeat(2)}`}))).toBe("01234567-89ab-cdef-0123-456789abcdef");
    expect(ruleIdOf(row({decision_ref: "filter:12"}))).toBeNull();
    expect(ruleIdOf(row({decision_ref: "rule:short"}))).toBeNull();
  });

  it("reports a blocked row as a false positive and a bypassed one as a false negative, and sends only what the schema takes", () => {
    expect(reportKindOf(row())).toBe("false_positive");
    expect(reportKindOf(row({action: "bypass"}))).toBe("false_negative");
    expect(reportKindOf(row({action: "redirect"}))).toBeNull();
    expect(feedbackDomain(row({qname: "a\\032b.test"}))).toBeUndefined();
    expect(feedbackRef(row({decision_ref: "service:7"}))).toBe("service:7");
    expect(feedbackRef(row({decision_ref: ""}))).toBeUndefined();
  });
});

describe("selection", () => {
  it("makes distinct names, at most 100, and says how many were left out", () => {
    const rows = Array.from({length: 130}, (_, i) => row({row_id: String(i), qname: `n${i % 120}.test`}));
    const {domains, over} = distinctDomains(rows);
    expect(domains).toHaveLength(100);
    expect(over).toBe(20);
  });

  it("leaves out a name that cannot be a rule", () => {
    expect(isRuleName("a.example.test")).toBe(true);
    expect(isRuleName("bad\\032name")).toBe(false);
    const r = ruleDomains([row({qname: "a.test"}), row({qname: "a.test"}), row({qname: "x\\032y"})]);
    expect(r).toEqual({domains: ["a.test"], over: 0, skipped: 1});
  });

  it("offers the name, a wildcard over its parent and the parent, and only the name for a short one", () => {
    expect(entryOffers("www.shop.example.test").map((o) => o.pattern)).toEqual(["www.shop.example.test", "*.shop.example.test", "shop.example.test"]);
    expect(entryOffers("example.test").map((o) => o.pattern)).toEqual(["example.test"]);
  });
});

describe("Real-Time", () => {
  it("puts the newest on top, never repeats a row, and keeps at most the limit", () => {
    const a = row({row_id: "1"});
    const b = row({row_id: "2"});
    const c = row({row_id: "3"});
    const first = mergeLive([], [a, b]);
    expect(first.map((r) => r.row_id)).toEqual(["2", "1"]);
    const second = mergeLive(first, [b, c]);
    expect(second.map((r) => r.row_id)).toEqual(["3", "2", "1"]);
    expect(mergeLive(second, [], 2)).toBe(second);
    expect(mergeLive(second, [row({row_id: "4"})], 2).map((r) => r.row_id)).toEqual(["4", "3"]);
  });
});

describe("the notice of a cut day", () => {
  const DAY = 86_400;
  const today = 20_000 * DAY;
  const now = today + 10 * 3600;
  const week = {from: now - 7 * DAY, to: now};
  const rows = (...cuts: {day: number; reason: "plan" | "disk"}[]) => ({max: 60_000_000, cuts});

  // Mutations: a notice without a cut; the newest day not chosen; a day outside the window named; Real-Time naming yesterday.
  it("names the newest cut day the shown rows touch", () => {
    expect(logCutNotice(rows(), week, now)).toBeNull();
    expect(logCutNotice(rows({day: today - 2 * DAY, reason: "plan"}, {day: today - 3 * DAY, reason: "disk"}), week, now)).toEqual({kind: "plan", day: today - 2 * DAY, resumesAt: undefined});
    expect(logCutNotice(rows({day: today - 10 * DAY, reason: "plan"}), week, now)).toBeNull();
    expect(logCutNotice(rows({day: today - DAY, reason: "plan"}), "live", now)).toBeNull();
    // A window that ends at midnight does not touch the day that starts there.
    expect(logCutNotice(rows({day: today, reason: "plan"}), {from: today - DAY, to: today}, now)).toBeNull();
    expect(logCutNotice(rows({day: today - DAY, reason: "disk"}), {from: today - 3600, to: now}, now)).toEqual({kind: "disk", day: today - DAY});
  });

  // Mutations: the time of the next midnight left out for today, given for a past day, or given for a cut of the disk.
  it("says when the plan's limit starts over after a cut of today, and nothing for the disk", () => {
    expect(logCutNotice(rows({day: today, reason: "disk"}, {day: today, reason: "plan"}), "live", now)).toEqual({kind: "plan", day: today, resumesAt: today + DAY});
    expect(logCutNotice(rows({day: today, reason: "disk"}), "live", now)).toEqual({kind: "disk", day: today});
  });

  // Mutation: a plan of zero shown as silent, or a status that has not come yet shown as a plan of zero.
  it("says that a plan of zero keeps no log, and nothing before the status is known", () => {
    expect(logCutNotice({max: 0, cuts: []}, null, now)).toEqual({kind: "none"});
    expect(logCutNotice(undefined, week, now)).toBeNull();
  });
});
