import {queryOptions, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {pollEvery} from "../../activity.ts";
import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import {nodeKeys} from "./nodes.ts";
import {pairKeys} from "./pairs.ts";

// P4b B10, p4b-proxy 8, 9.1 and 13.1. The resolver document of a node (mode, groups with their upstreams in order, rules in order, the health
// the node reported of each upstream) and the bind addresses. Both writes are `admin-fresh`, so a screen calls them through
// `useCheckedWrite().write` and compares the document it saw with the one on the server first.

type S = components["schemas"];
export type NodeResolver = S["NodeResolver"];
export type ResolverRequest = S["ResolverRequest"];
export type ResolverGroup = S["ResolverGroup"];
export type ResolverUpstream = S["ResolverUpstream"];
export type ResolverRule = S["ResolverRule"];
export type ResolverUpstreamIn = S["ResolverUpstreamIn"];
export type ResolverGroupIn = S["ResolverGroupIn"];
export type ResolverRuleIn = S["ResolverRuleIn"];
export type ResolverHealth = S["ResolverHealth"];
export type ResolveMode = NodeResolver["mode"];
export type UpstreamKind = ResolverUpstream["kind"];
export type RuleMatchType = NonNullable<ResolverRule["match_type"]>;
export type NodeBindRequest = S["NodeBindRequest"];

/** The bounds of D31 (p4b-proxy 12): the route refuses more. */
export const RESOLVER_MAX_UPSTREAMS = 16;
export const RESOLVER_MAX_GROUPS = 8;
export const RESOLVER_MAX_RULES = 128;
/** The nodes report upstream health with each Heartbeat, written every 30 s, so the page asks again about as often. */
export const RESOLVER_POLL_MS = 30_000;

export const resolverKeys = {
  all: ["admin", "resolver"] as const,
  node: (id: string) => ["admin", "resolver", id] as const,
};

export const nodeResolverQueryOptions = (id: string) =>
  queryOptions({
    queryKey: resolverKeys.node(id),
    queryFn: async ({signal}) => required(await adminApi.GET("/nodes/{id}/resolver", {params: {path: {id}}, signal})),
    refetchInterval: pollEvery(RESOLVER_POLL_MS),
    retry: shouldRetry,
  });
export const useNodeResolver = (id: string) => useQuery(nodeResolverQueryOptions(id));

export function usePutNodeResolver() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({id, ...body}: ResolverRequest & {id: string}) => required(await adminApi.PUT("/nodes/{id}/resolver", {params: {path: {id}}, body})),
    onSuccess: (doc, {id}) => queryClient.setQueryData(resolverKeys.node(id), doc),
    onSettled: () => {
      // A node's resolve_mode is on the node itself, and the Xray pages show what a location is used by.
      void queryClient.invalidateQueries({queryKey: resolverKeys.all});
      void queryClient.invalidateQueries({queryKey: nodeKeys.all});
    },
  });
}

export function usePutNodeBindAddresses() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({id, ...body}: NodeBindRequest & {id: string}) => required(await adminApi.PUT("/nodes/{id}/bind-addresses", {params: {path: {id}}, body})),
    // The answer is the node after the change. Put it in the node's query before anything else reads it: a form that follows the server
    // would otherwise see the old addresses until the refetch below lands, take them for another admin's change and put them back in the
    // fields it has just saved (and report a conflict to an edit typed in that time).
    onSuccess: (node, {id}) => queryClient.setQueryData(nodeKeys.one(id), node),
    onSettled: () => {
      void queryClient.invalidateQueries({queryKey: nodeKeys.all});
      void queryClient.invalidateQueries({queryKey: nodeKeys.overview});
      void queryClient.invalidateQueries({queryKey: pairKeys.all});
    },
  });
}
