import {keepPreviousData, queryOptions, useQuery} from "@tanstack/react-query";

import {pollEvery} from "../activity.ts";
import {api} from "../client.ts";
import {required} from "../core.ts";
import {hasCode} from "../errors.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";
import {filterKey} from "./support.ts";

// Spec p5-analytics 8.2, 8.5. The read routes of the Statistics page: the status, the summary, the series and the top lists. Each widget has
// its own query, so one that fails or is too heavy shows its own state and the others carry on.
//
// A scope is plain strings and numbers. A domain in it is a value of the person's own page and not a secret, but it still never goes in a
// page URL (8.1): the screen holds it in state, and the key below is the cache's and nobody's address bar.

export type AnalyticsStatus = components["schemas"]["AnalyticsStatus"];
export type AnalyticsSummary = components["schemas"]["AnalyticsSummary"];
export type AnalyticsSeries = components["schemas"]["AnalyticsSeries"];
export type AnalyticsTop = components["schemas"]["AnalyticsTop"];
export type AnalyticsTopItem = AnalyticsTop["items"][number];
export type AnalyticsCoverage = components["schemas"]["AnalyticsCoverage"];
export type AnalyticsStep = components["schemas"]["AnalyticsRange"]["step"];

export type TopBy = "endpoint" | "client" | "category" | "filter" | "service" | "rule" | "domain" | "source_country" | "destination_country" | "source_network" | "destination_network";
export type TopSort = "desc" | "asc" | "trending";
export type StatsAction = "block" | "bypass" | "redirect";

/** The range in Unix seconds and what the page is refined by. An absent field is not a filter. */
export type StatsScope = {
  from: number;
  to: number;
  profile?: string;
  endpoint?: string;
  /** Only with `endpoint`. */
  client?: string;
  action?: StatsAction;
  category?: number;
  filter?: number;
  service?: number;
  /** A custom rule's id as 32 lower case hexadecimal digits. */
  rule?: string;
  domain?: string;
  sourceCountry?: string;
  destinationCountry?: string;
  sourceAsn?: number;
  destinationAsn?: number;
};

export const analyticsKeys = {
  all: ["analytics"] as const,
  status: ["analytics", "status"] as const,
  summary: (view: string) => ["analytics", "summary", view] as const,
  series: (view: string) => ["analytics", "series", view] as const,
  top: (view: string, list: string) => ["analytics", "top", view, list] as const,
  logs: (view: string) => ["analytics", "logs", view] as const,
};

/** The query string of a scope, in the names of the API. */
export function scopeQuery(scope: StatsScope) {
  return {
    from: scope.from,
    to: scope.to,
    ...(scope.profile ? {profile_id: scope.profile} : {}),
    ...(scope.endpoint ? {endpoint_id: scope.endpoint} : {}),
    ...(scope.endpoint && scope.client ? {client_id: scope.client} : {}),
    ...(scope.action ? {action: scope.action} : {}),
    ...(scope.category !== undefined ? {category: scope.category} : {}),
    ...(scope.filter !== undefined ? {filter: scope.filter} : {}),
    ...(scope.service !== undefined ? {service: scope.service} : {}),
    ...(scope.rule ? {rule: scope.rule} : {}),
    ...(scope.domain ? {domain: scope.domain} : {}),
    ...(scope.sourceCountry ? {source_country: scope.sourceCountry} : {}),
    ...(scope.destinationCountry ? {destination_country: scope.destinationCountry} : {}),
    ...(scope.sourceAsn !== undefined ? {source_asn: scope.sourceAsn} : {}),
    ...(scope.destinationAsn !== undefined ? {destination_asn: scope.destinationAsn} : {}),
  };
}

/** A scope as one string for a query key (a key part is never an object). */
export const scopeKey = (scope: StatsScope): string => filterKey({...scopeQuery(scope)});

/**
 * Retry as the app does (a network error or a 503, twice), except for the two refusals that asking again cannot change: a range that is
 * too heavy, and an analytics store that says it is away (it also sends Retry-After, and the page has a Refresh button for it).
 */
const retryRead = (count: number, error: unknown): boolean => !hasCode(error, "analytics_too_heavy", "analytics_unavailable") && shouldRetry(count, error);

const STATUS_POLL_MS = 60_000;

export const analyticsStatusQuery = () =>
  queryOptions({
    queryKey: analyticsKeys.status,
    queryFn: async ({signal}) => required(await api.GET("/analytics/status", {signal})),
    retry: shouldRetry,
    // The status is Postgres alone, so it answers while ClickHouse does not. It is polled only while someone is at the page (activity.ts).
    refetchInterval: pollEvery(STATUS_POLL_MS),
  });

export function useAnalyticsStatus() {
  return useQuery(analyticsStatusQuery());
}

export const analyticsSummaryQuery = (scope: StatsScope) =>
  queryOptions({
    queryKey: analyticsKeys.summary(scopeKey(scope)),
    queryFn: async ({signal}) => required(await api.GET("/analytics/summary", {params: {query: scopeQuery(scope)}, signal})),
    retry: retryRead,
    placeholderData: keepPreviousData,
  });

export function useAnalyticsSummary(scope: StatsScope) {
  return useQuery(analyticsSummaryQuery(scope));
}

export const analyticsSeriesQuery = (scope: StatsScope) =>
  queryOptions({
    queryKey: analyticsKeys.series(scopeKey(scope)),
    queryFn: async ({signal}) => required(await api.GET("/analytics/series", {params: {query: scopeQuery(scope)}, signal})),
    retry: retryRead,
    placeholderData: keepPreviousData,
  });

export function useAnalyticsSeries(scope: StatsScope) {
  return useQuery(analyticsSeriesQuery(scope));
}

export type TopRequest = {by: TopBy; sort?: TopSort; limit?: number};

export const analyticsTopQuery = (scope: StatsScope, request: TopRequest) =>
  queryOptions({
    queryKey: analyticsKeys.top(scopeKey(scope), filterKey({by: request.by, sort: request.sort ?? "desc", limit: request.limit ?? 10})),
    queryFn: async ({signal}) =>
      required(
        await api.GET("/analytics/top", {
          params: {query: {...scopeQuery(scope), by: request.by, sort: request.sort ?? "desc", limit: request.limit ?? 10}},
          signal,
        }),
      ),
    retry: retryRead,
    placeholderData: keepPreviousData,
  });

export function useAnalyticsTop(scope: StatsScope, request: TopRequest, options: {enabled?: boolean} = {}) {
  return useQuery({...analyticsTopQuery(scope, request), enabled: options.enabled ?? true});
}
