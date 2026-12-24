import {queryOptions, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import {erasureKeys} from "./erasures.ts";
import {userKeys} from "./users.ts";

// p7-admin-ops 5.1 to 5.7 and 7.2. One user's account for the support page and every action on it. Every write is `admin-fresh`
// (the page runs it through `useCheckedWrite().send`); the ones that answer a secret (a reset, a re-issue) hand it to the caller and
// keep nothing: the page moves it into its own state and resets the mutation. No answer holds a log row or the content of a profile.

type S = components["schemas"];
export type TenantView = S["TenantView"];
export type AdminReason = S["AdminReason"];
export type AdminReasonRequest = S["AdminReasonRequest"];
export type SuspendTenantRequest = S["SuspendTenantRequest"];
export type EndpointHoldRequest = S["EndpointHoldRequest"];
export type AddIpRangeRequest = S["AddIpRangeRequest"];
export type AdminIpClaim = S["AdminIpClaim"];
export type ResetUserRequest = S["ResetUserRequest"];
export type UserResetResult = S["UserResetResult"];
export type LogoutUserRequest = S["LogoutUserRequest"];
export type RevokedCounts = S["RevokedCounts"];
export type DeleteTenantRequest = S["DeleteTenantRequest"];
export type AdminErasure = S["AdminErasure"];
export type AdminEndpointRow = S["AdminEndpointRow"];
export type SetTenantPlanRequest = S["SetTenantPlanRequest"];
export type SetTenantEntitlementsRequest = S["SetTenantEntitlementsRequest"];
export type TenantEntitlements = S["TenantEntitlements"];
export type LimitUsage = S["LimitUsage"];
export type PlanLimitKey = S["PlanLimitKey"];
export type OneTimePasswordIssued = S["OneTimePasswordIssued"];
export type ChangeUserPhoneRequest = S["ChangeUserPhoneRequest"];
export type AdminPhoneChange = S["AdminPhoneChange"];
export type TenantAdminEvent = S["TenantAdminEvent"];

/** The closed list of reasons (`tenant_admin_events.reason`, p7-admin-ops 3 item 4), in the order the dialogs show them. */
export const ADMIN_REASONS = ["user_request", "support", "abuse", "payment", "security", "legal", "test", "other"] as const satisfies readonly AdminReason[];

/** The twelve limits of a plan, in the order a page shows them (p7-admin-ops 7.1; the last is p5-analytics 5.6). */
export const PLAN_LIMIT_KEYS = [
  "max_profiles",
  "max_endpoints",
  "max_clients_per_endpoint",
  "max_authorized_ips",
  "max_api_tokens",
  "max_rules_per_request",
  "max_rules_per_profile",
  "max_wildcards_per_profile",
  "max_realtime_sessions",
  "max_publishes_per_hour",
  "max_ip_claims",
  "max_log_rows_per_day",
] as const satisfies readonly PlanLimitKey[];

export const tenantKeys = {
  all: ["admin", "tenants"] as const,
  view: (id: string) => ["admin", "tenants", "view", id] as const,
};

export const tenantQueryOptions = (id: string) =>
  queryOptions({
    queryKey: tenantKeys.view(id),
    queryFn: async ({signal}) => required(await adminApi.GET("/tenants/{tenant_id}", {params: {path: {tenant_id: id}}, signal})),
    retry: shouldRetry,
  });

/** `GET /tenants/{tenant_id}`. A tenant of another id, or one that never existed, is 404 `not_found`: the page says so and does not retry. */
export function useTenant(id: string) {
  return useQuery(tenantQueryOptions(id));
}

/** What every write refreshes: the page's own view and the lists that carry the tenant's status, hold and plan. */
function useAfterWrite(tenantId: string) {
  const queryClient = useQueryClient();
  return {
    queryClient,
    /** Puts the answer of a write that returns the whole view into the cache, and marks every list stale. */
    setView: (view: TenantView) => {
      queryClient.setQueryData(tenantKeys.view(tenantId), view);
      void queryClient.invalidateQueries({queryKey: userKeys.all});
    },
    refresh: () => {
      void queryClient.invalidateQueries({queryKey: tenantKeys.view(tenantId)});
      void queryClient.invalidateQueries({queryKey: userKeys.all});
    },
  };
}

export function useSuspendTenant(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: SuspendTenantRequest) => required(await adminApi.POST("/tenants/{tenant_id}:suspend", {params: {path: {tenant_id: tenantId}}, body})),
    onSuccess: after.setView,
  });
}

export function useActivateTenant(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: AdminReasonRequest) => required(await adminApi.POST("/tenants/{tenant_id}:activate", {params: {path: {tenant_id: tenantId}}, body})),
    onSuccess: after.setView,
  });
}

export function useHoldEndpoint(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async ({endpointId, ...body}: EndpointHoldRequest & {endpointId: string}) =>
      required(await adminApi.PUT("/tenants/{tenant_id}/endpoints/{endpoint_id}/hold", {params: {path: {tenant_id: tenantId, endpoint_id: endpointId}}, body})),
    onSuccess: after.refresh,
  });
}

/**
 * `POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims` (p7-admin-ops 6.5): support adds a range for an Endpoint of this user. The answer is the
 * new claim, and it also refreshes the claims list of the Claims page, which carries the same row. The key is the one of `claimKeys` in claims.ts, written out
 * here because claims.ts imports this file.
 */
export function useAddIpRange(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async ({endpointId, ...body}: AddIpRangeRequest & {endpointId: string}) =>
      required(await adminApi.POST("/tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims", {params: {path: {tenant_id: tenantId, endpoint_id: endpointId}}, body})),
    onSuccess: () => {
      after.refresh();
      void after.queryClient.invalidateQueries({queryKey: ["admin", "claims"]});
    },
  });
}

/** The answer holds the one-time password of a `password` reset, shown once: the caller takes it and resets the mutation. */
export function useResetUser(tenantId: string, userId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: ResetUserRequest) =>
      required(await adminApi.POST("/tenants/{tenant_id}/users/{user_id}:reset", {params: {path: {tenant_id: tenantId, user_id: userId}}, body})),
    // Not returned: see useCreateUser. The password waits for nothing.
    onSuccess: after.refresh,
  });
}

/** `POST .../one-time-password` (T-536, AUTH 10.7). Asks the step-up token every time. The answer holds the password, shown once. */
export function useReissueOneTimePassword(tenantId: string, userId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async () =>
      required(await adminApi.POST("/tenants/{tenant_id}/users/{user_id}/one-time-password", {params: {path: {tenant_id: tenantId, user_id: userId}}, body: {}})),
    onSuccess: after.refresh,
  });
}

export function useLogoutUser(tenantId: string, userId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: LogoutUserRequest) =>
      required(await adminApi.POST("/tenants/{tenant_id}/users/{user_id}:logout", {params: {path: {tenant_id: tenantId, user_id: userId}}, body})),
    onSuccess: after.refresh,
  });
}

/** p7-admin-ops 5.12. Asks the step-up token on every call (D88). The answer is the waiting change; the view carries it from then on. */
export function useChangeUserPhone(tenantId: string, userId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: ChangeUserPhoneRequest) =>
      required(await adminApi.POST("/tenants/{tenant_id}/users/{user_id}:change-phone", {params: {path: {tenant_id: tenantId, user_id: userId}}, body})),
    onSuccess: after.refresh,
  });
}

export function useCancelUserPhoneChange(tenantId: string, userId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: AdminReasonRequest) => {
      await adminApi.POST("/tenants/{tenant_id}/users/{user_id}:cancel-phone-change", {params: {path: {tenant_id: tenantId, user_id: userId}}, body});
    },
    onSuccess: after.refresh,
  });
}

/** Asks the step-up token on every call (D88). Answers 202 with the erasure; the view then reads `deleting`. */
export function useDeleteTenant(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: DeleteTenantRequest) => required(await adminApi.POST("/tenants/{tenant_id}:delete", {params: {path: {tenant_id: tenantId}}, body})),
    onSuccess: () => {
      after.refresh();
      void after.queryClient.invalidateQueries({queryKey: erasureKeys.all});
    },
  });
}

export function useUndeleteTenant(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: AdminReasonRequest) => required(await adminApi.POST("/tenants/{tenant_id}:undelete", {params: {path: {tenant_id: tenantId}}, body})),
    onSuccess: (view) => {
      after.setView(view);
      void after.queryClient.invalidateQueries({queryKey: erasureKeys.all});
    },
  });
}

export function useUnlockProfile(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async ({profileId, ...body}: AdminReasonRequest & {profileId: string}) => {
      await adminApi.POST("/tenants/{tenant_id}/profiles/{profile_id}:unlock", {params: {path: {tenant_id: tenantId, profile_id: profileId}}, body});
    },
    onSuccess: after.refresh,
  });
}

export function useSetTenantPlan(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: SetTenantPlanRequest) => required(await adminApi.PUT("/tenants/{tenant_id}/plan", {params: {path: {tenant_id: tenantId}}, body})),
    onSuccess: after.setView,
  });
}

export function useSetTenantEntitlements(tenantId: string) {
  const after = useAfterWrite(tenantId);
  return useMutation({
    mutationFn: async (body: SetTenantEntitlementsRequest) => required(await adminApi.PUT("/tenants/{tenant_id}/entitlements", {params: {path: {tenant_id: tenantId}}, body})),
    onSuccess: after.setView,
  });
}
