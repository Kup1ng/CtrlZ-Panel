import {infiniteQueryOptions, keepPreviousData, useInfiniteQuery} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";

// p7-admin-ops 5.5. The erasures of accounts, newest first: the steps with their times. A row holds random ids and times only; it outlives the tenant.

export type AdminErasure = components["schemas"]["AdminErasure"];
export const ERASURE_STATES = ["open", "done"] as const;
export type ErasureState = (typeof ERASURE_STATES)[number];

export const erasureKeys = {all: ["admin", "erasures"] as const, list: (state: string) => ["admin", "erasures", "list", state] as const};

export const erasuresQueryOptions = (state: ErasureState | "" = "") =>
  infiniteQueryOptions({
    queryKey: erasureKeys.list(state),
    queryFn: async ({pageParam, signal}) =>
      required(await adminApi.GET("/erasures", {params: {query: {...(state ? {state} : {}), cursor: pageParam, limit: 50}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

export function useErasures(state: ErasureState | "" = "") {
  return useInfiniteQuery({...erasuresQueryOptions(state), placeholderData: keepPreviousData});
}
