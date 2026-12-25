import {infiniteQueryOptions, keepPreviousData, useInfiniteQuery, useMutation, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import {tenantKeys, type AdminReasonRequest} from "./tenants.ts";

// p7-admin-ops 6. IP claims wider than /32 and suspended ones. A claim is read here with the tenant's phone and the `overlaps` boolean.

type S = components["schemas"];
export type AdminIpClaim = S["AdminIpClaim"];
export type SuspendIpClaimsRequest = S["SuspendIpClaimsRequest"];
export type SuspendIpClaimsResult = S["SuspendIpClaimsResult"];

// The API has no `waiting` view since D82: no claim waits for an approval. `all` is its default.
export const CLAIM_VIEWS = ["all", "suspended"] as const;
export type ClaimView = (typeof CLAIM_VIEWS)[number];
/** The serve-the-runbook bound of 6.3: one call suspends at most this many claims. */
export const SUSPEND_BATCH_MAX = 200;

export const claimKeys = {all: ["admin", "claims"] as const, list: (view: string, tenant: string) => ["admin", "claims", "list", view, tenant] as const};

export const claimsQueryOptions = (view: ClaimView = "all", tenantId = "") =>
  infiniteQueryOptions({
    queryKey: claimKeys.list(view, tenantId),
    queryFn: async ({pageParam, signal}) =>
      required(await adminApi.GET("/ip-claims", {params: {query: {view, ...(tenantId ? {tenant_id: tenantId} : {}), cursor: pageParam, limit: 50}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

/** `tenantId` narrows to one tenant; the page takes it from a search by tenant id, and an empty string is no filter. */
export function useIpClaims(view: ClaimView, tenantId = "") {
  return useInfiniteQuery({...claimsQueryOptions(view, tenantId), placeholderData: keepPreviousData});
}

/** `POST .../ip-claims/{claim_id}:lift`: a suspended claim goes to `released`; the tenant proves the address again with the Endpoint link (6.3). */
export function useLiftClaim() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({tenantId, claimId, ...body}: AdminReasonRequest & {tenantId: string; claimId: string}) => {
      const params = {path: {tenant_id: tenantId, claim_id: claimId}};
      return required(await adminApi.POST("/tenants/{tenant_id}/ip-claims/{claim_id}:lift", {params, body}));
    },
    onSettled: () => {
      void queryClient.invalidateQueries({queryKey: claimKeys.all});
      void queryClient.invalidateQueries({queryKey: tenantKeys.all});
    },
  });
}

/** `POST .../ip-claims/{claim_id}:delete`: support takes back an active range it made (6.4); the claim goes to `released`. */
export function useDeleteRange() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async ({tenantId, claimId, ...body}: AdminReasonRequest & {tenantId: string; claimId: string}) => {
      const params = {path: {tenant_id: tenantId, claim_id: claimId}};
      return required(await adminApi.POST("/tenants/{tenant_id}/ip-claims/{claim_id}:delete", {params, body}));
    },
    onSettled: () => {
      void queryClient.invalidateQueries({queryKey: claimKeys.all});
      void queryClient.invalidateQueries({queryKey: tenantKeys.all});
    },
  });
}

/** `POST /ip-claims:suspend`: one transaction for each item, so the answer says which were suspended and which were not (6.3). */
export function useSuspendClaims() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: SuspendIpClaimsRequest) => required(await adminApi.POST("/ip-claims:suspend", {body})),
    onSettled: () => {
      void queryClient.invalidateQueries({queryKey: claimKeys.all});
      void queryClient.invalidateQueries({queryKey: tenantKeys.all});
    },
  });
}
