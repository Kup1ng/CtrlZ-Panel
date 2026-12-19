import {infiniteQueryOptions, keepPreviousData, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {isUserPresent, pollEvery} from "../../activity.ts";
import {required} from "../../core.ts";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import type {
  Accepted,
  CatalogRequestRow,
  CatalogStatus,
  CoverageView,
  DomainEdit,
  DomainOrigin,
  FilterRow,
  GeoipLookup,
  GeoipView,
  ListEdit,
  ListName,
  ListRow,
  OverrideRow,
  Page,
  RevisionDetail,
  RevisionRow,
  ServiceCreate,
  ServiceDetail,
  ServiceFlag,
  ServiceList,
  ServicePatch,
  ServiceState,
  SourceRow,
  VersionDetail,
  VersionSummary,
} from "./catalogTypes.ts";

export * from "./catalogTypes.ts";

// P6 catalogue, p6-catalog 15.1 and 16.1. Every call goes through `catalogCalls` below, the one seam, over the generated admin client (the routes are in
// `admin.d.ts` since A1), so a page never builds a path. Every write is `admin-fresh`, so a screen calls the mutations through `useCheckedWrite().send`. A 202
// answers `{request_id}` and the page follows the row of `GET /catalog/requests/{id}`.

/** The status and the lists move with the worker's runs (minutes); a request moves in seconds. */
export const CATALOG_POLL_MS = 15_000;
export const REQUEST_POLL_MS = 2_000;
export const SERVICE_PAGE_SIZE = 50;
export const LIST_PAGE_SIZE = 50;

export type ServiceQuery = {q: string; category: string; state: string; flag: ServiceFlag | ""};
export type ListQuery = {q: string; origin: string};

export const catalogKeys = {
  all: ["admin", "catalog"] as const,
  status: ["admin", "catalog", "status"] as const,
  sources: ["admin", "catalog", "sources"] as const,
  revisions: (source: string) => ["admin", "catalog", "revisions", source] as const,
  revision: (id: string) => ["admin", "catalog", "revision", id] as const,
  revisionsAll: ["admin", "catalog", "revisions"] as const,
  versions: ["admin", "catalog", "versions"] as const,
  version: (v: number) => ["admin", "catalog", "versions", v] as const,
  filters: ["admin", "catalog", "filters"] as const,
  services: (q: ServiceQuery) => ["admin", "catalog", "services", q.q, q.category, q.state, q.flag] as const,
  servicesAll: ["admin", "catalog", "services"] as const,
  service: (slug: string) => ["admin", "catalog", "service", slug] as const,
  list: (name: ListName, q: ListQuery) => ["admin", "catalog", "lists", name, q.q, q.origin] as const,
  listsAll: ["admin", "catalog", "lists"] as const,
  overrides: ["admin", "catalog", "overrides"] as const,
  coverage: ["admin", "catalog", "coverage"] as const,
  geoip: ["admin", "catalog", "geoip"] as const,
  request: (id: string) => ["admin", "catalog", "request", id] as const,
};

/** Every call of 15.1 that the pages make, as plain functions over the generated admin client. A page never builds a path. */
export const catalogCalls = {
  async status(signal?: AbortSignal): Promise<CatalogStatus> {
    return required(await adminApi.GET("/catalog/status", {signal}));
  },
  async sources(signal?: AbortSignal): Promise<{items: SourceRow[]}> {
    return required(await adminApi.GET("/catalog/sources", {signal}));
  },
  async setSourceEnabled(id: string, enabled: boolean): Promise<void> {
    await adminApi.PATCH("/catalog/sources/{id}", {params: {path: {id}}, body: {enabled}});
  },
  async revisions(source: string, signal?: AbortSignal): Promise<{items: RevisionRow[]}> {
    return required(await adminApi.GET("/catalog/sources/{id}/revisions", {params: {path: {id: source}}, signal}));
  },
  async revision(id: string, signal?: AbortSignal): Promise<RevisionDetail> {
    return required(await adminApi.GET("/catalog/revisions/{id}", {params: {path: {id}}, signal}));
  },
  async decide(id: string, verb: "accept" | "reject" | "reopen", note?: string): Promise<Accepted> {
    const init = {params: {path: {id}}, body: note ? {note} : {}};
    switch (verb) {
      case "accept":
        return required(await adminApi.POST("/catalog/revisions/{id}:accept", init));
      case "reject":
        return required(await adminApi.POST("/catalog/revisions/{id}:reject", init));
      case "reopen":
        return required(await adminApi.POST("/catalog/revisions/{id}:reopen", init));
    }
  },
  async versions(cursor: string | undefined, signal?: AbortSignal): Promise<Page<VersionSummary>> {
    return required(await adminApi.GET("/catalog/versions", {params: {query: {cursor, limit: 20}}, signal}));
  },
  async version(v: number, signal?: AbortSignal): Promise<VersionDetail> {
    return required(await adminApi.GET("/catalog/versions/{v}", {params: {path: {v}}, signal}));
  },
  async rebuild(acceptImports?: {slug: string; rows_sha256: string}[]): Promise<Accepted> {
    return required(await adminApi.POST("/catalog/versions:rebuild", {body: acceptImports && acceptImports.length > 0 ? {accept_imports: acceptImports} : {}}));
  },
  async restore(body: {source?: string; replaces?: string}): Promise<Accepted> {
    return required(await adminApi.POST("/catalog/versions:restore", {body}));
  },
  async request(id: string, signal?: AbortSignal): Promise<CatalogRequestRow> {
    return required(await adminApi.GET("/catalog/requests/{id}", {params: {path: {id}}, signal}));
  },
  async filters(signal?: AbortSignal): Promise<{items: FilterRow[]}> {
    return required(await adminApi.GET("/catalog/filters", {signal}));
  },
  async services(q: ServiceQuery, cursor: string | undefined, signal?: AbortSignal): Promise<ServiceList> {
    const query = {q: q.q || undefined, category: q.category || undefined, state: (q.state || undefined) as ServiceState | undefined, flag: q.flag || undefined, cursor, limit: SERVICE_PAGE_SIZE};
    return required(await adminApi.GET("/catalog/services", {params: {query}, signal}));
  },
  async service(slug: string, signal?: AbortSignal): Promise<ServiceDetail> {
    return required(await adminApi.GET("/catalog/services/{slug}", {params: {path: {slug}}, signal}));
  },
  async createService(body: ServiceCreate): Promise<ServiceDetail> {
    return required(await adminApi.POST("/catalog/services", {body}));
  },
  async patchService(slug: string, body: ServicePatch): Promise<ServiceDetail> {
    return required(await adminApi.PATCH("/catalog/services/{slug}", {params: {path: {slug}}, body}));
  },
  async editDomains(slug: string, body: DomainEdit): Promise<ServiceDetail> {
    return required(await adminApi.POST("/catalog/services/{slug}/domains", {params: {path: {slug}}, body}));
  },
  async checkServices(): Promise<Accepted> {
    return required(await adminApi.POST("/catalog/services:check"));
  },
  async list(name: ListName, q: ListQuery, cursor: string | undefined, signal?: AbortSignal): Promise<Page<ListRow>> {
    const query = {q: q.q || undefined, origin: (q.origin || undefined) as DomainOrigin | undefined, cursor, limit: LIST_PAGE_SIZE};
    return required(await adminApi.GET("/catalog/lists/{list}", {params: {path: {list: name}, query}, signal}));
  },
  async editList(name: ListName, body: ListEdit): Promise<void> {
    await adminApi.POST("/catalog/lists/{list}", {params: {path: {list: name}}, body});
  },
  async overrides(signal?: AbortSignal): Promise<{items: OverrideRow[]}> {
    return required(await adminApi.GET("/catalog/overrides", {signal}));
  },
  async deleteOverride(id: string): Promise<void> {
    await adminApi.DELETE("/catalog/overrides/{id}", {params: {path: {id}}});
  },
  async coverage(signal?: AbortSignal): Promise<CoverageView> {
    return required(await adminApi.GET("/catalog/coverage", {signal}));
  },
  async geoip(signal?: AbortSignal): Promise<GeoipView> {
    return required(await adminApi.GET("/catalog/geoip", {signal}));
  },
  async lookup(addr: string, signal?: AbortSignal): Promise<GeoipLookup> {
    return required(await adminApi.GET("/catalog/geoip/lookup", {params: {query: {addr}}, signal}));
  },
};

// ---- reads -------------------------------------------------------------------------------------------------------------------------

export const catalogStatusQueryOptions = () => queryOptions({queryKey: catalogKeys.status, queryFn: ({signal}) => catalogCalls.status(signal), refetchInterval: pollEvery(CATALOG_POLL_MS), retry: shouldRetry});
export const useCatalogStatus = () => useQuery(catalogStatusQueryOptions());

export const useCatalogSources = () => useQuery({queryKey: catalogKeys.sources, queryFn: ({signal}) => catalogCalls.sources(signal), refetchInterval: pollEvery(CATALOG_POLL_MS), retry: shouldRetry});

export const useSourceRevisions = (source: string, enabled = true) =>
  useQuery({queryKey: catalogKeys.revisions(source), queryFn: ({signal}) => catalogCalls.revisions(source, signal), enabled, retry: shouldRetry});

export const useRevision = (id: string | null) =>
  useQuery({queryKey: catalogKeys.revision(id ?? ""), queryFn: ({signal}) => catalogCalls.revision(id!, signal), enabled: id !== null, retry: shouldRetry});

export const useVersion = (v: number | null) =>
  useQuery({queryKey: catalogKeys.version(v ?? 0), queryFn: ({signal}) => catalogCalls.version(v!, signal), enabled: v !== null, retry: shouldRetry});

export const versionsQueryOptions = () =>
  infiniteQueryOptions({
    queryKey: catalogKeys.versions,
    queryFn: ({pageParam, signal}) => catalogCalls.versions(pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });
export const useCatalogVersions = () => useInfiniteQuery(versionsQueryOptions());

export const useCatalogFilters = () => useQuery({queryKey: catalogKeys.filters, queryFn: ({signal}) => catalogCalls.filters(signal), refetchInterval: pollEvery(CATALOG_POLL_MS), retry: shouldRetry});

export const useCatalogServices = (q: ServiceQuery) =>
  useInfiniteQuery({
    queryKey: catalogKeys.services(q),
    queryFn: ({pageParam, signal}) => catalogCalls.services(q, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
    // The rows and the category list stay while the next search loads, or the category Select would empty on each change of the key.
    placeholderData: keepPreviousData,
  });

export const useCatalogService = (slug: string | null) =>
  useQuery({queryKey: catalogKeys.service(slug ?? ""), queryFn: ({signal}) => catalogCalls.service(slug!, signal), enabled: slug !== null, retry: shouldRetry});

export const useCatalogList = (name: ListName, q: ListQuery) =>
  useInfiniteQuery({
    queryKey: catalogKeys.list(name, q),
    queryFn: ({pageParam, signal}) => catalogCalls.list(name, q, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
    // Only within one list: the rows of another list must never stand in for this one while it loads (the never-proxied one is private).
    placeholderData: (previous, previousQuery) => (previousQuery?.queryKey[3] === name ? previous : undefined),
  });

export const useCatalogOverrides = () => useQuery({queryKey: catalogKeys.overrides, queryFn: ({signal}) => catalogCalls.overrides(signal), retry: shouldRetry});
export const useCatalogCoverage = () => useQuery({queryKey: catalogKeys.coverage, queryFn: ({signal}) => catalogCalls.coverage(signal), retry: shouldRetry});
export const useCatalogGeoip = () => useQuery({queryKey: catalogKeys.geoip, queryFn: ({signal}) => catalogCalls.geoip(signal), refetchInterval: pollEvery(CATALOG_POLL_MS), retry: shouldRetry});

/**
 * When to ask for a request's row again. Three things end the poll with no verdict: nobody at the page (every authenticated request slides the
 * admin's 15-minute idle limit, so a request that stays queued must not keep the session alive, R44), a read that failed with nothing to show (the
 * row was swept, 404, or the API is down: the note draws the error and its Retry, and a retry resumes the poll), and a terminal state.
 */
export function requestPollInterval(query: {status: string; data?: {state: string}}, present: boolean = isUserPresent()): number | false {
  const state = query.data?.state;
  if (state === "done" || state === "failed") return false;
  if (query.status === "error" && !query.data) return false;
  return present ? REQUEST_POLL_MS : false;
}

/** The row of a request the admin made, asked every 2 s until it is `done` or `failed` (see `requestPollInterval`). */
export const useCatalogRequest = (id: string | null) =>
  useQuery({
    queryKey: catalogKeys.request(id ?? ""),
    queryFn: ({signal}) => catalogCalls.request(id!, signal),
    enabled: id !== null,
    refetchInterval: (query) => requestPollInterval(query.state),
    staleTime: 0,
    retry: shouldRetry,
  });

// ---- writes ------------------------------------------------------------------------------------------------------------------------

/** After a write the lists that it can move are asked again. A failed write refreshes them too, because a refusal names a state that moved. */
function useRefresh() {
  const queryClient = useQueryClient();
  return (...keys: (readonly unknown[])[]) => Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({queryKey})));
}

export function useSetSourceEnabled() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {id: string; enabled: boolean}) => catalogCalls.setSourceEnabled(v.id, v.enabled), onSettled: () => refresh(catalogKeys.sources, catalogKeys.status, catalogKeys.filters)});
}

export function useDecideRevision() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (v: {id: string; verb: "accept" | "reject" | "reopen"; note?: string}) => catalogCalls.decide(v.id, v.verb, v.note),
    onSettled: () => refresh(catalogKeys.sources, catalogKeys.status, catalogKeys.revisionsAll),
  });
}

export function useRebuild() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (acceptImports?: {slug: string; rows_sha256: string}[]) => catalogCalls.rebuild(acceptImports), onSettled: () => refresh(catalogKeys.status)});
}

export function useRestore() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (body: {source?: string; replaces?: string}) => catalogCalls.restore(body), onSettled: () => refresh(catalogKeys.status, catalogKeys.sources)});
}

export function useCreateService() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (body: ServiceCreate) => catalogCalls.createService(body), onSettled: () => refresh(catalogKeys.servicesAll, catalogKeys.overrides)});
}

export function usePatchService() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {slug: string; body: ServicePatch}) => catalogCalls.patchService(v.slug, v.body), onSettled: () => refresh(catalogKeys.servicesAll, catalogKeys.overrides)});
}

export function useEditServiceDomains() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {slug: string; body: DomainEdit}) => catalogCalls.editDomains(v.slug, v.body), onSettled: () => refresh(catalogKeys.servicesAll, catalogKeys.overrides)});
}

export function useCheckServices() {
  return useMutation({mutationFn: () => catalogCalls.checkServices()});
}

export function useEditList() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {name: ListName; body: ListEdit}) => catalogCalls.editList(v.name, v.body), onSettled: () => refresh(catalogKeys.listsAll, catalogKeys.overrides)});
}

export function useDeleteOverride() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (id: string) => catalogCalls.deleteOverride(id), onSettled: () => refresh(catalogKeys.overrides, catalogKeys.listsAll, catalogKeys.servicesAll)});
}

/** A lookup changes nothing: it is a read the admin asks for, so it is a mutation only to run on a press. */
export function useGeoipLookup() {
  return useMutation({mutationFn: (addr: string) => catalogCalls.lookup(addr)});
}
