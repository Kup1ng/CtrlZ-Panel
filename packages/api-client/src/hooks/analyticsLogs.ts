import {infiniteQueryOptions, keepPreviousData, useInfiniteQuery} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";
import {analyticsKeys} from "./analytics.ts";
import {filterKey} from "./support.ts";
import {hasCode} from "../errors.ts";

// Spec p5-analytics 8.2, 8.4, 8.7. The read routes of the Activity Log: a page of rows by cursor and the CSV of the same rows. Real-Time is
// `analyticsStream.ts`. The filters are lists of at most 20 values that the route takes as repeated parameters.

export type AnalyticsLogRow = components["schemas"]["AnalyticsLogRow"];
export type AnalyticsLogPage = components["schemas"]["AnalyticsLogPage"];

export const LOG_ACTIONS = ["block", "bypass", "redirect"] as const;
export const LOG_PROTOCOLS = ["udp", "tcp", "doh", "dot", "doq", "doh3"] as const;
export const LOG_RCODES = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "other"] as const;
export type LogAction = (typeof LOG_ACTIONS)[number];
export type LogProtocol = (typeof LOG_PROTOCOLS)[number];
export type LogRcode = (typeof LOG_RCODES)[number];

/** The most values one filter takes (the route's `maxItems`). */
export const LOG_FILTER_MAX = 20;
export const LOG_PAGE_SIZES = [25, 50, 100] as const;
export type LogPageSize = (typeof LOG_PAGE_SIZES)[number];

export type LogFilterValues = {
  endpoint: readonly string[];
  /** Ids of client rows. The route takes them with one Endpoint, and the page enforces it. */
  client: readonly string[];
  profile: readonly string[];
  action: readonly LogAction[];
  protocol: readonly LogProtocol[];
  rcode: readonly LogRcode[];
  qtype: readonly number[];
  filter: readonly number[];
  service: readonly number[];
  location: readonly number[];
};

export const NO_LOG_FILTERS: LogFilterValues = {endpoint: [], client: [], profile: [], action: [], protocol: [], rcode: [], qtype: [], filter: [], service: [], location: []};

/** The range in Unix seconds, the filters and the search text. An empty list or text is not a filter. */
export type LogScope = {from: number; to: number; filters: LogFilterValues; q?: string};

const list = <T,>(values: readonly T[]): T[] | undefined => (values.length === 0 ? undefined : values.slice(0, LOG_FILTER_MAX));

/** The query of the list and the export routes, in the names of the API (the stream takes the same without the range). */
export function logParams(scope: LogScope) {
  const f = scope.filters;
  const q = scope.q?.trim();
  return {
    from: scope.from,
    to: scope.to,
    endpoint_id: list(f.endpoint),
    // A client means something only inside one Endpoint.
    client_id: f.endpoint.length === 1 ? list(f.client) : undefined,
    profile_id: list(f.profile),
    action: list(f.action),
    protocol: list(f.protocol),
    rcode: list(f.rcode),
    qtype: list(f.qtype),
    filter: list(f.filter),
    service: list(f.service),
    location: list(f.location),
    ...(q ? {q} : {}),
  };
}

/** The filters and the text of a scope for the stream, which has no range. */
export function logStreamParams(scope: Pick<LogScope, "filters" | "q">) {
  const p = logParams({from: 0, to: 1, ...scope});
  return {endpoint_id: p.endpoint_id, client_id: p.client_id, profile_id: p.profile_id, action: p.action, protocol: p.protocol, rcode: p.rcode, qtype: p.qtype, filter: p.filter, service: p.service, location: p.location, q: scope.q?.trim() || undefined};
}

/** A scope as one string for a query key (a key part is never an object). */
export const logScopeKey = (scope: LogScope, limit: number): string => {
  const p = logParams(scope);
  return filterKey({
    from: p.from,
    to: p.to,
    limit,
    endpoint: p.endpoint_id?.join(","),
    client: p.client_id?.join(","),
    profile: p.profile_id?.join(","),
    action: p.action?.join(","),
    protocol: p.protocol?.join(","),
    rcode: p.rcode?.join(","),
    qtype: p.qtype?.join(","),
    filter: p.filter?.join(","),
    service: p.service?.join(","),
    location: p.location?.join(","),
    q: scope.q?.trim() || undefined,
  });
};

/** Retry as the app does, except for the refusals that asking again cannot change. */
const retryRead = (count: number, error: unknown): boolean => !hasCode(error, "analytics_too_heavy", "analytics_unavailable", "range_outside_retention") && shouldRetry(count, error);

export const analyticsLogsQuery = (scope: LogScope, limit: LogPageSize) =>
  infiniteQueryOptions({
    queryKey: analyticsKeys.logs(logScopeKey(scope, limit)),
    queryFn: async ({pageParam, signal}) =>
      required(await api.GET("/analytics/logs", {params: {query: {...logParams(scope), limit, ...(pageParam ? {cursor: pageParam} : {})}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: AnalyticsLogPage) => last.next_cursor,
    retry: retryRead,
    placeholderData: keepPreviousData,
  });

/** The rows of a scope, a page at a time. `enabled` is off while Real-Time is on, so the list is not read for nothing. */
export function useAnalyticsLogs(scope: LogScope, limit: LogPageSize, options: {enabled?: boolean} = {}) {
  const query = useInfiniteQuery({...analyticsLogsQuery(scope, limit), enabled: options.enabled ?? true});
  return {...query, rows: query.data?.pages.flatMap((p) => p.rows) ?? [], coverage: query.data?.pages[0]?.coverage};
}

/** `GET /analytics/logs/export`: the file as text (the server's byte order mark is dropped by decoding, and the saver puts it back), and whether it was cut. */
export async function exportAnalyticsLogs(scope: LogScope, tz: string): Promise<{text: string; truncated: boolean}> {
  const query = {...logParams(scope), tz};
  const result = (await api.GET("/analytics/logs/export", {params: {query}, parseAs: "text"})) as unknown as {data?: string; response: Response};
  return {text: required(result), truncated: result.response.headers.get("X-Ctrlz-Truncated") === "1"};
}
