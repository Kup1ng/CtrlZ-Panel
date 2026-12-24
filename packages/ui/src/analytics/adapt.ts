import type {AnalyticsSeries, AnalyticsStep, AnalyticsSummary, AnalyticsTop, AnalyticsTopItem} from "@ctrlz/api-client/hooks/analytics.ts";

import type {ChartPoint, GeoRow, KpiTile} from "./model.ts";

// The one place where the answers of the analytics routes (spec p5-analytics 8.2) become the shapes of the kit (`model.ts`). The page passes
// nothing else to `StatsChart`, `KpiRow` and `GeoView`, so a change in either side is a change here and a test here.

/** The length of one step in milliseconds. The day step is 24 hours here: a zone with a daylight saving day has one that is an hour off, which the chart's own grid tolerates. */
export function stepMs(step: AnalyticsStep): number {
  switch (step) {
    case "5m":
      return 5 * 60_000;
    case "30m":
      return 30 * 60_000;
    case "3h":
      return 3 * 3_600_000;
    case "1d":
      return 86_400_000;
  }
}

/** Series points are Unix seconds with `block`, `bypass` and `redirect`; a chart point is epoch milliseconds with the kit's names. */
export function seriesPoints(series: AnalyticsSeries): ChartPoint[] {
  return series.points.map((p) => ({t: p.t * 1000, blocked: p.block, bypassed: p.bypass, redirected: p.redirect}));
}

/** The four tiles of the KPI row. The queries of a tile are `value`, and the equal period before it is `previous`, null when the server sent none because that period is not all there. */
export function kpiTiles(summary: AnalyticsSummary): KpiTile[] {
  const {current, previous} = summary;
  return [
    {id: "all", value: current.queries, previous: previous?.queries ?? null, refused: current.refused},
    {id: "blocked", value: current.blocked, previous: previous?.blocked ?? null},
    {id: "bypassed", value: current.bypassed, previous: previous?.bypassed ?? null},
    {id: "redirected", value: current.redirected, previous: previous?.redirected ?? null},
  ];
}

/** A country row is a top item's key and its queries. A row with no key (an "other" row) has no country, and is kept with an empty code so it lists as Unknown. */
export function geoRows(top: AnalyticsTop): GeoRow[] {
  return top.items.map((item) => ({code: item.key ?? "", count: item.queries}));
}

/** The encrypted protocols first, then the two plain ones, in the order the Security Overview draws them. */
export const PROTOCOLS = ["doh", "dot", "doq", "doh3", "tcp", "udp"] as const;
export type Protocol = (typeof PROTOCOLS)[number];
export const ENCRYPTED: readonly Protocol[] = ["doh", "dot", "doq", "doh3"];

export type ProtocolRow = {protocol: Protocol; queries: number; /** 0 to 1, of every query counted by protocol. */ share: number; encrypted: boolean};

export function protocolRows(summary: AnalyticsSummary): ProtocolRow[] {
  const by = summary.encrypted.by_protocol;
  const total = PROTOCOLS.reduce((n, p) => n + by[p], 0);
  return PROTOCOLS.map((protocol) => ({protocol, queries: by[protocol], share: total > 0 ? by[protocol] / total : 0, encrypted: ENCRYPTED.includes(protocol)}));
}

// ---- Traffic categories -----------------------------------------------------------------------------------------------------

export type CategoryGroupId = NonNullable<AnalyticsTopItem["group"]>;
export const CATEGORY_GROUPS: readonly CategoryGroupId[] = ["security", "content", "services", "uncategorized"];

export type CategoryRow = {id: number; queries: number; share: number};
export type CategoryGroupRow = {group: CategoryGroupId; queries: number; share: number; categories: CategoryRow[]};

/**
 * The category list as groups (6.6). A group row has the sum of its categories, and its categories keep the order the list came in (the
 * order the person asked for). Groups are ordered by their own sum in the same direction, so a descending list reads from the largest.
 */
export function categoryGroups(top: AnalyticsTop, order: "desc" | "asc"): CategoryGroupRow[] {
  const groups = new Map<CategoryGroupId, CategoryGroupRow>();
  for (const item of top.items) {
    const id = Number(item.key);
    if (item.key === undefined || !Number.isInteger(id)) continue;
    const group = item.group ?? "uncategorized";
    const row = groups.get(group) ?? {group, queries: 0, share: 0, categories: []};
    row.queries += item.queries;
    row.share += item.share;
    row.categories.push({id, queries: item.queries, share: item.share});
    groups.set(group, row);
  }
  const sign = order === "desc" ? -1 : 1;
  return [...groups.values()].sort((a, b) => sign * (a.queries - b.queries));
}

/** The text of a coverage reason, as one key of `analytics.coverage`. Kept as a list so a test sees that the API's set is the page's set. */
export const COVERAGE_REASONS = ["retention", "cleared", "raw_only", "level", "shed", "lost", "delayed", "capped", "disk_low"] as const;
