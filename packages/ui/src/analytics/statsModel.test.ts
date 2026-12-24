import type {AnalyticsTopItem} from "@ctrlz/api-client/hooks/analytics.ts";
import {describe, expect, it} from "vitest";

import {
  addChip,
  customProblem,
  hrefWithState,
  parseUrlState,
  presetWindow,
  rangeDisabled,
  refineOf,
  removeChip,
  retentionStart,
  scopeOf,
  urlParamsOf,
  type Chip,
} from "./statsModel.ts";

const EP = "11111111-2222-4333-8444-555555555555";
const CL = "66666666-7777-4888-8999-aaaaaaaaaaaa";
const item = (extra: Partial<AnalyticsTopItem>): AnalyticsTopItem => ({queries: 1, share: 1, ...extra});

describe("ranges", () => {
  it("offers a range while the aggregate retention covers it", () => {
    expect(rangeDisabled("12m", 6)).toBe(true);
    expect(rangeDisabled("6m", 6)).toBe(false);
    expect(rangeDisabled("7d", 0)).toBe(false);
    expect(rangeDisabled("12m", undefined)).toBe(false);
  });
  it("ends a preset at now", () => {
    expect(presetWindow("24h", 1_000_000)).toEqual({from: 1_000_000 - 86_400, to: 1_000_000});
    expect(presetWindow("12m", 1_000_000_000).to - presetWindow("12m", 1_000_000_000).from).toBeLessThanOrEqual(366 * 86_400);
  });
  it("starts the calendar at the retention, never earlier than the API's 366 days", () => {
    expect(retentionStart(1_000_000_000, 3)).toBe(1_000_000_000 - 90 * 86_400);
    expect(retentionStart(1_000_000_000, 24)).toBe(1_000_000_000 - 366 * 86_400);
    expect(retentionStart(1_000_000_000, undefined)).toBeUndefined();
  });
  it("judges a custom window", () => {
    expect(customProblem({from: 10, to: 10}, 1000)).toBe("order");
    expect(customProblem({from: 10, to: 5000}, 1000)).toBe("future");
    expect(customProblem({from: 1, to: 1 + 367 * 86_400}, 1_000_000_000)).toBe("long");
    expect(customProblem({from: 100, to: 900}, 1000)).toBeNull();
  });
});

describe("chips", () => {
  it("keeps one value for each kind, and drops the client of another Endpoint", () => {
    let chips: Chip[] = addChip([], {kind: "endpoint", value: EP});
    chips = addChip(chips, {kind: "client", value: CL, endpoint: EP});
    expect(chips).toHaveLength(2);
    chips = addChip(chips, {kind: "endpoint", value: "99999999-2222-4333-8444-555555555555"});
    expect(chips.map((c) => c.kind)).toEqual(["endpoint"]);
    chips = addChip(chips, {kind: "domain", value: "a.test"});
    chips = addChip(chips, {kind: "domain", value: "b.test"});
    expect(chips.filter((c) => c.kind === "domain").map((c) => c.value)).toEqual(["b.test"]);
  });
  it("closes the client with its Endpoint", () => {
    const chips: Chip[] = [{kind: "endpoint", value: EP}, {kind: "client", value: CL, endpoint: EP}, {kind: "category", value: "3"}];
    expect(removeChip(chips, "endpoint").map((c) => c.kind)).toEqual(["category"]);
    expect(removeChip(chips, "client").map((c) => c.kind)).toEqual(["endpoint", "category"]);
  });
});

describe("Refine", () => {
  it("makes a chip from a row as the reader writes its key", () => {
    expect(refineOf("filter", item({key: "filter:12", label: "Malware"}))).toEqual({kind: "filter", value: "12", label: "Malware"});
    expect(refineOf("service", item({key: "service:7"}))?.value).toBe("7");
    expect(refineOf("rule", item({key: `rule:${"a".repeat(32)}`}))?.value).toBe("a".repeat(32));
    expect(refineOf("category", item({key: "14"}))).toEqual({kind: "category", value: "14"});
    expect(refineOf("source_country", item({key: "ir"}))).toEqual({kind: "source_country", value: "IR"});
    expect(refineOf("destination_network", item({key: "13335"}))?.kind).toBe("destination_network");
    expect(refineOf("client", item({key: CL, endpoint_id: EP, label: "Laptop"}))).toEqual({kind: "client", value: CL, label: "Laptop", endpoint: EP});
  });
  it("makes none for an other row, a missing key or a value the API would refuse", () => {
    expect(refineOf("domain", item({other: true}))).toBeNull();
    expect(refineOf("domain", item({}))).toBeNull();
    expect(refineOf("source_country", item({key: ""}))).toBeNull();
    expect(refineOf("source_country", item({key: "Iran"}))).toBeNull();
    expect(refineOf("rule", item({key: "rule:zz"}))).toBeNull();
    expect(refineOf("client", item({key: CL}))).toBeNull();
    expect(refineOf("domain", item({key: "Bad Name.test"}))).toBeNull();
    // An escaped name the log shows can be refined on, also when it is longer than a name of the DNS (P5 8.2).
    const escaped = `${"\\200".repeat(200)}.test`;
    expect(refineOf("domain", item({key: escaped}))?.value).toBe(escaped);
    expect(refineOf("domain", item({key: "a".repeat(1025)}))).toBeNull();
  });
  // C12-r2-1: the id of a deleted Endpoint, client or rule is a 404 for every widget, so its row offers no Refine.
  it("makes none for a row of a deleted Endpoint, client or rule, and still for a deleted filter name or other kinds", () => {
    expect(refineOf("endpoint", item({key: EP, deleted: true}))).toBeNull();
    expect(refineOf("client", item({key: CL, endpoint_id: EP, deleted: true}))).toBeNull();
    expect(refineOf("rule", item({key: `rule:${"a".repeat(32)}`, deleted: true}))).toBeNull();
    expect(refineOf("endpoint", item({key: EP, deleted: false}))?.kind).toBe("endpoint");
    expect(refineOf("domain", item({key: "a.test", deleted: true}))?.kind).toBe("domain");
  });
});

describe("scope", () => {
  it("carries the window, the profile and each chip, and the client only inside its Endpoint", () => {
    const scope = scopeOf({
      window: {from: 1, to: 2},
      profile: EP,
      chips: [{kind: "endpoint", value: EP}, {kind: "client", value: CL}, {kind: "filter", value: "12"}, {kind: "source_network", value: "13335"}, {kind: "domain", value: "a.test"}],
    });
    expect(scope).toEqual({from: 1, to: 2, profile: EP, endpoint: EP, client: CL, filter: 12, sourceAsn: 13335, domain: "a.test"});
    expect(scopeOf({window: {from: 1, to: 2}, profile: null, chips: [{kind: "client", value: CL}]})).toEqual({from: 1, to: 2});
  });
});

describe("the page's URL", () => {
  it("writes everything but the default range, the dialog parameters and a domain", () => {
    const params = urlParamsOf({range: "7d", custom: null, profile: null, chips: [{kind: "domain", value: "a.test"}, {kind: "category", value: "3"}, {kind: "source_country", value: "DE"}]});
    expect(params.range).toBe("7d");
    expect(params.category).toBe("3");
    expect(params.src).toBe("DE");
    expect(Object.values(params)).not.toContain("a.test");
    expect(urlParamsOf({range: "24h", custom: null, profile: null, chips: []}).range).toBeNull();
    const custom = urlParamsOf({range: "custom", custom: {from: 5, to: 9}, profile: null, chips: []});
    expect([custom.range, custom.from, custom.to]).toEqual(["custom", "5", "9"]);
  });
  it("reads a link back, dropping what is not valid", () => {
    const read = (query: string) => parseUrlState(new URLSearchParams(query));
    expect(read(`range=30d&profile=${EP}&endpoint=${EP}&client=${CL}&dst=de`)).toMatchObject({range: "30d", profile: EP, chips: [{kind: "endpoint"}, {kind: "client", endpoint: EP}, {kind: "destination_country", value: "DE"}]});
    expect(read("range=forever&profile=x&filter=abc&rule=zz").chips).toEqual([]);
    expect(read("range=custom&from=100&to=50").range).toBe("24h");
    expect(read("range=custom&from=100&to=500")).toMatchObject({range: "custom", custom: {from: 100, to: 500}});
    // A client with no Endpoint has no meaning.
    expect(read(`client=${CL}`).chips).toEqual([]);
  });
  it("keeps the dialog's parameter when it writes its own", () => {
    expect(hrefWithState("https://x.test/fa/analytics/statistics?ruleDialog=add-edit-rule&range=7d", {range: null, category: "3"})).toBe("/fa/analytics/statistics?ruleDialog=add-edit-rule&category=3");
  });
});
