import {queryOptions, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {pollEvery} from "../../activity.ts";
import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import {nodeKeys} from "./nodes.ts";

// P4b, p4b-proxy 13.1 and 14.1. The locations of the nodes, their Xray configs, the releases and the proxy settings. Every write is
// `admin-fresh`, so a screen calls them through `useCheckedWrite().send`. No list returns a fragment: the reveal and the parse are the two
// calls that do, and neither is cached here (a fragment is a credential, so its answer is never put in the query cache).

type S = components["schemas"];
export type XrayConfigView = S["XrayConfigView"];
export type XrayConfigState = S["XrayConfigState"];
export type XrayLocation = S["XrayLocation"];
export type XrayLocationKey = S["XrayLocationKey"];
export type XrayConfigInput = S["XrayConfigInput"];
export type XrayConfigPut = S["XrayConfigPut"];
export type XrayCandidate = S["XrayCandidate"];
export type XrayParseResult = S["XrayParseResult"];
export type XrayLocationRow = S["XrayLocationRow"];
export type XrayNodeRelease = S["XrayNodeRelease"];
export type XrayReleases = S["XrayReleases"];
export type ProxySettings = S["ProxySettings"];
export type XrayConfigRevealed = S["XrayConfigRevealed"];

/** The most configs a node holds (3.2 item 2, D31). */
export const XRAY_CONFIGS_MAX = 64;
/** The most share links in one paste (7.3). */
export const XRAY_LINKS_MAX = 100;
/** The largest body of the parse request, in bytes: the route bounds 64 KiB of the JSON body, so a page counts encoded bytes and not characters. */
export const XRAY_PASTE_MAX = 64 * 1024;
/** The nodes report their configs every 30 s, so the page asks again about as often (6.4). */
export const XRAY_POLL_MS = 30_000;

export const xrayKeys = {
  all: ["admin", "xray"] as const,
  configs: (node: string) => ["admin", "xray", "configs", node] as const,
  locations: ["admin", "xray", "locations"] as const,
  releases: ["admin", "xray", "releases"] as const,
  proxy: ["admin", "xray", "proxy"] as const,
};

export const nodeXrayConfigsQueryOptions = (node: string) =>
  queryOptions({
    queryKey: xrayKeys.configs(node),
    queryFn: async ({signal}) => required(await adminApi.GET("/nodes/{id}/xray-configs", {params: {path: {id: node}}, signal})).items,
    refetchInterval: pollEvery(XRAY_POLL_MS),
    retry: shouldRetry,
  });
export const useNodeXrayConfigs = (node: string) => useQuery(nodeXrayConfigsQueryOptions(node));

export const locationsQueryOptions = () =>
  queryOptions({
    queryKey: xrayKeys.locations,
    queryFn: async ({signal}) => required(await adminApi.GET("/locations", {signal})).items,
    refetchInterval: pollEvery(XRAY_POLL_MS),
    retry: shouldRetry,
  });
export const useLocations = () => useQuery(locationsQueryOptions());

export const xrayReleasesQueryOptions = () =>
  queryOptions({
    queryKey: xrayKeys.releases,
    queryFn: async ({signal}) => required(await adminApi.GET("/xray/releases", {signal})),
    refetchInterval: pollEvery(XRAY_POLL_MS),
    retry: shouldRetry,
  });
export const useXrayReleases = () => useQuery(xrayReleasesQueryOptions());

export const proxySettingsQueryOptions = () =>
  queryOptions({
    queryKey: xrayKeys.proxy,
    queryFn: async ({signal}) => required(await adminApi.GET("/settings/proxy", {signal})),
    retry: shouldRetry,
  });
export const useProxySettings = () => useQuery(proxySettingsQueryOptions());

/** A change of a config moves the lists of its node, the locations page, the releases page (what the new allow-list refuses) and the node itself. */
function useInvalidateXray() {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({queryKey: xrayKeys.all});
    void queryClient.invalidateQueries({queryKey: nodeKeys.all});
  };
}

export function useCreateXrayConfigs() {
  const invalidate = useInvalidateXray();
  return useMutation({
    mutationFn: async ({node, configs}: {node: string; configs: XrayConfigInput[]}) =>
      required(await adminApi.POST("/nodes/{id}/xray-configs", {params: {path: {id: node}}, body: {configs}})).items,
    onSettled: invalidate,
  });
}

export function useUpdateXrayConfig() {
  const invalidate = useInvalidateXray();
  return useMutation({
    mutationFn: async ({id, ...body}: XrayConfigPut & {id: string}) => required(await adminApi.PUT("/xray-configs/{id}", {params: {path: {id}}, body})),
    onSettled: invalidate,
  });
}

/** Resolves to `{location_removed}`: true when the delete took the location from a pair that used it (200), false for the plain 204. */
export function useDeleteXrayConfig() {
  const invalidate = useInvalidateXray();
  return useMutation({
    mutationFn: async (id: string) => {
      // The error middleware throws for a non-2xx, so what comes back is the 204 (no body) or the 200 of a removed location.
      const {data} = await adminApi.DELETE("/xray-configs/{id}", {params: {path: {id}}});
      return {location_removed: data?.location_removed === true};
    },
    onSettled: invalidate,
  });
}

export function useCopyXrayConfigs() {
  const invalidate = useInvalidateXray();
  return useMutation({
    mutationFn: async ({node, to, ids}: {node: string; to: string; ids: string[]}) =>
      required(await adminApi.POST("/nodes/{id}/xray-configs:copy", {params: {path: {id: node}}, body: {to_node_id: to, ids}})).items,
    onSettled: invalidate,
  });
}

/** The one door out for the credentials of an exit. The answer holds a fragment, so no cache keeps it: `gcTime` 0 and the caller drops it on close. */
export function useRevealXrayConfig() {
  return useMutation({
    gcTime: 0,
    mutationFn: async (id: string) => required(await adminApi.POST("/xray-configs/{id}:reveal", {params: {path: {id}}})),
  });
}

/** Writes nothing. The answer holds fragments, so it is kept only in the dialog's state. */
export function useParseXray() {
  return useMutation({
    gcTime: 0,
    mutationFn: async ({node, text}: {node: string; text: string}) => required(await adminApi.POST("/xray-configs:parse", {body: {node_id: node, text}})),
  });
}

export function useFetchXray() {
  const invalidate = useInvalidateXray();
  return useMutation({
    mutationFn: async ({node, version}: {node: string; version: string}) =>
      required(await adminApi.POST("/nodes/{id}/xray:fetch", {params: {path: {id: node}}, body: {version}})),
    onSettled: invalidate,
  });
}

export function useSaveProxySettings() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: ProxySettings) => required(await adminApi.PUT("/settings/proxy", {body})),
    onSuccess: (settings) => queryClient.setQueryData(xrayKeys.proxy, settings),
  });
}
