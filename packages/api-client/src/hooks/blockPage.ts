import {infiniteQueryOptions, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {pollEvery} from "../activity.ts";
import {api} from "../client.ts";
import {required} from "../core.ts";
import {hasCode} from "../errors.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";
import {noteLockedProfile} from "./optimistic.ts";
import {blockPageKeys, profileKeys} from "./profileKeys.ts";
import {isUuid} from "./support.ts";

// P4b 13.2: the branded block page of a profile, its logo, the account's root certificate and the unblock requests. A page is
// written whole (PUT replaces the row), so the form sends every member and an absent one clears it.

export type BlockPage = components["schemas"]["BlockPage"];
export type BlockPageWrite = components["schemas"]["BlockPageWrite"];
export type BlockRoot = components["schemas"]["BlockRoot"];
export type UnblockRequest = components["schemas"]["UnblockRequest"];
export type UnblockPage = components["schemas"]["UnblockPage"];
export type UnblockStatus = UnblockRequest["status"];

export const blockPageQuery = (profileId: string | undefined) =>
  queryOptions({
    queryKey: blockPageKeys.page(profileId ?? ""),
    queryFn: async ({signal}) => required(await api.GET("/profiles/{id}/block-page", {params: {path: {id: profileId!}}, signal})),
    enabled: isUuid(profileId),
    retry: shouldRetry,
  });

export function useBlockPage(profileId: string | undefined) {
  return useQuery(blockPageQuery(profileId));
}

/** `PUT /profiles/{id}/block-page`. A 423 makes the frame read the profile again, so its lock banner shows. */
export function useSaveBlockPage(profileId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: BlockPageWrite) => required(await api.PUT("/profiles/{id}/block-page", {params: {path: {id: profileId}}, body})),
    onSuccess: (page) => queryClient.setQueryData(blockPageKeys.page(profileId), page),
    onError: (error) => noteLockedProfile(queryClient, profileId, error),
    // A page the profile does not have yet may have been made by the write; the root certificate follows from it.
    onSettled: () => void queryClient.invalidateQueries({queryKey: blockPageKeys.root}),
  });
}

/** `POST /assets`: the logo, as base64. The answer is the id the page names. */
export function useUploadLogo() {
  return useMutation({
    mutationFn: async (data: string) => required(await api.POST("/assets", {body: {data}})),
  });
}

/** The URL an image of the tenant is read from: a path of the panel, never an address elsewhere. */
export const assetPath = (id: string): string => `/api/v1/assets/${encodeURIComponent(id)}`;

/** Where the three files of the root certificate are served: only here, over the panel's HTTPS (10.3). */
export const blockRootFilePath = (format: "crt" | "pem" | "mobileconfig"): string => `/api/v1/block-page/certificate/${format}`;

/**
 * `GET /block-page/certificate`. `not_ready` (409) is a state and not a failure: the page has been made and the hub has not yet issued
 * the root, or no page has been made. It is not retried, and the card says what to do; a refetch runs while it waits.
 */
export const blockRootQuery = () =>
  queryOptions({
    queryKey: blockPageKeys.root,
    queryFn: async ({signal}) => required(await api.GET("/block-page/certificate", {signal})),
    retry: (count, error) => !hasCode(error, "not_ready") && shouldRetry(count, error),
    // The hub gives the certificate within seconds of the first page; ask again while it is not there, and stop once it is.
    refetchInterval: (query) => (query.state.error && hasCode(query.state.error, "not_ready") ? pollEvery(10_000)() : false),
  });

export function useBlockRoot(options: {enabled?: boolean} = {}) {
  return useQuery({...blockRootQuery(), enabled: options.enabled ?? true});
}

/**
 * `POST /block-page/certificate`: the account's empty root is made, so the hub gives it a certificate. The certificate section sends it when
 * `GET` answers `not_ready`: an account that never chose Branded has no root, and nothing else would make one for it (p4b-proxy 6.5).
 */
export function useEnsureBlockRoot() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      await api.POST("/block-page/certificate");
    },
    onSuccess: () => void queryClient.invalidateQueries({queryKey: blockPageKeys.root}),
  });
}

export const UNBLOCK_PAGE_SIZE = 50;

export const unblockRequestsQuery = (status: "open" | UnblockStatus = "open") =>
  infiniteQueryOptions({
    queryKey: blockPageKeys.unblock(status),
    queryFn: async ({pageParam, signal}) =>
      required(await api.GET("/unblock-requests", {params: {query: {...(status === "open" ? {} : {status}), cursor: pageParam, limit: UNBLOCK_PAGE_SIZE}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

export function useUnblockRequests(status: "open" | UnblockStatus = "open") {
  return useInfiniteQuery(unblockRequestsQuery(status));
}

/** The one-row read behind the sidebar counter, polled while someone is at the page (the bell's rule, activity.ts). */
export const unblockCountQueryOptions = () =>
  queryOptions({
    queryKey: blockPageKeys.unblockCount,
    queryFn: async ({signal}) => required(await api.GET("/unblock-requests", {params: {query: {limit: 1}}, signal})),
    select: (page: UnblockPage) => page.new_count,
    refetchInterval: pollEvery(60_000),
    retry: shouldRetry,
  });

/** `PATCH /unblock-requests/{id}`: mark read or dismiss. Every list and the counter are read again. */
export function usePatchUnblock() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({id, status}: {id: string; status: "read" | "dismissed"}) =>
      required(await api.PATCH("/unblock-requests/{id}", {params: {path: {id}}, body: {status}})),
    onSettled: () => void queryClient.invalidateQueries({queryKey: blockPageKeys.unblockAll}),
  });
}

/** `POST /unblock-requests/{id}:allow`: a Bypass rule for the name, and the request is handled. The rules of the profile change too. */
export function useAllowUnblock() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({id, expiresIn}: {id: string; profileId: string; expiresIn?: "1h" | "1d" | "1w" | "1m"}) =>
      required(await api.POST("/unblock-requests/{id}:allow", {params: {path: {id}}, body: expiresIn ? {expires_in: expiresIn} : {}})),
    onError: (error, {profileId}) => noteLockedProfile(queryClient, profileId, error),
    onSettled: (_data, _error, {profileId}) => {
      void queryClient.invalidateQueries({queryKey: blockPageKeys.unblockAll});
      void queryClient.invalidateQueries({queryKey: profileKeys.rulesOf(profileId)});
      void queryClient.invalidateQueries({queryKey: profileKeys.list});
    },
  });
}
