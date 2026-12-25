import type {AnalyticsSeries, AnalyticsSummary, AnalyticsTop} from "@ctrlz/api-client/hooks/analytics.ts";
import {describe, expect, it} from "vitest";

import {categoryGroups, geoRows, kpiTiles, protocolRows, seriesPoints, stepMs} from "./adapt.ts";

const coverage = {from: 0, to: 1, share: 1, reasons: []};
const range = {from: 0, to: 1, step: "30m", tz: "Asia/Tehran", tz_snapped: false} as const;

describe("the adapter of the 8.2 answers", () => {
  it("maps a series point to a chart point once: seconds to milliseconds, and the kit's names", () => {
    const series: AnalyticsSeries = {range, coverage, points: [{t: 1_700_000_000, block: 3, bypass: 20, redirect: 1}]};
    expect(seriesPoints(series)).toEqual([{t: 1_700_000_000_000, blocked: 3, bypassed: 20, redirected: 1}]);
  });

  it("knows the length of each step", () => {
    expect(stepMs("5m")).toBe(300_000);
    expect(stepMs("30m")).toBe(1_800_000);
    expect(stepMs("3h")).toBe(10_800_000);
    expect(stepMs("1d")).toBe(86_400_000);
  });

  const counts = (queries: number, blocked: number, bypassed: number, redirected: number, refused: number) => ({queries, blocked, bypassed, redirected, refused});
  const summary = {
    range,
    current: counts(100, 10, 80, 5, 5),
    previous: counts(50, 4, 40, 6, 0),
    encrypted: {share: 0.5, by_protocol: {udp: 10, tcp: 10, doh: 60, dot: 10, doq: 5, doh3: 5}},
    benign_blocks: {count: 1, share: 0.1},
    home_country: {share: 0.9, countries: [], coverage},
    coverage,
  } satisfies AnalyticsSummary;

  it("turns the summary into the four tiles, with the refused line on All queries only", () => {
    const tiles = kpiTiles(summary);
    expect(tiles.map((t) => t.id)).toEqual(["all", "blocked", "bypassed", "redirected"]);
    expect(tiles[0]).toEqual({id: "all", value: 100, previous: 50, refused: 5});
    expect(tiles[1]).toEqual({id: "blocked", value: 10, previous: 4});
    expect(tiles[3]?.refused).toBeUndefined();
  });

  it("gives no earlier figure, not a zero, when the server sent no earlier period", () => {
    const {previous, ...without} = summary;
    expect(previous.queries).toBe(50);
    expect(kpiTiles(without).map((t) => t.previous)).toEqual([null, null, null, null]);
  });

  it("lists the six protocols, the encrypted four first, with shares that add to one", () => {
    const rows = protocolRows(summary);
    expect(rows.map((r) => r.protocol)).toEqual(["doh", "dot", "doq", "doh3", "tcp", "udp"]);
    expect(rows.filter((r) => r.encrypted)).toHaveLength(4);
    expect(rows.reduce((n, r) => n + r.share, 0)).toBeCloseTo(1);
  });

  it("gives no share and no NaN for a period with no queries", () => {
    const empty = {...summary, encrypted: {share: 0, by_protocol: {udp: 0, tcp: 0, doh: 0, dot: 0, doq: 0, doh3: 0}}};
    expect(protocolRows(empty).every((r) => r.share === 0)).toBe(true);
  });

  it("maps a top item to a country row, and an item with no key to an empty code", () => {
    const top: AnalyticsTop = {range, coverage, rest: 0, total: 7, items: [{key: "IR", queries: 5, share: 0.7}, {queries: 2, share: 0.3, other: true}]};
    expect(geoRows(top)).toEqual([{code: "IR", count: 5}, {code: "", count: 2}]);
  });

  it("groups categories by the group the API names and orders the groups by their sum", () => {
    const top: AnalyticsTop = {
      range,
      coverage,
      rest: 0,
      total: 100,
      items: [
        {key: "17", queries: 40, share: 0.4, group: "content"},
        {key: "14", queries: 30, share: 0.3, group: "security"},
        {key: "1", queries: 20, share: 0.2, group: "content"},
        {key: "16", queries: 10, share: 0.1, group: "security"},
        {key: "oops", queries: 99, share: 0},
      ],
    };
    const desc = categoryGroups(top, "desc");
    expect(desc.map((g) => [g.group, g.queries])).toEqual([["content", 60], ["security", 40]]);
    expect(desc[0]?.categories.map((c) => c.id)).toEqual([17, 1]);
    expect(categoryGroups(top, "asc").map((g) => g.group)).toEqual(["security", "content"]);
  });
});
