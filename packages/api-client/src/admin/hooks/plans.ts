import {queryOptions, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import {tenantKeys} from "./tenants.ts";
import {userKeys} from "./users.ts";

// p7-admin-ops 7.1. Plans: at most 50, one is the default. A plan states every limit, each within its maximum (7.3).

type S = components["schemas"];
export type Plan = S["Plan"];
export type PlanWrite = S["PlanWrite"];

export const planKeys = {all: ["admin", "plans"] as const};

export const plansQueryOptions = () =>
  queryOptions({
    queryKey: planKeys.all,
    queryFn: async ({signal}) => required(await adminApi.GET("/plans", {signal})),
    retry: shouldRetry,
  });

export function usePlans() {
  return useQuery(plansQueryOptions());
}

/** A plan write moves the tenant counts of the list, the plan names of the users and the usage a tenant page shows. */
function useRefreshPlans() {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({queryKey: planKeys.all});
    void queryClient.invalidateQueries({queryKey: userKeys.all});
    void queryClient.invalidateQueries({queryKey: tenantKeys.all});
  };
}

export function useCreatePlan() {
  const refresh = useRefreshPlans();
  return useMutation({mutationFn: async (body: PlanWrite) => required(await adminApi.POST("/plans", {body})), onSuccess: refresh});
}

export function useUpdatePlan() {
  const refresh = useRefreshPlans();
  return useMutation({
    mutationFn: async ({id, ...body}: PlanWrite & {id: string}) => required(await adminApi.PUT("/plans/{id}", {params: {path: {id}}, body})),
    onSuccess: refresh,
  });
}

export function useDeletePlan() {
  const refresh = useRefreshPlans();
  return useMutation({
    mutationFn: async (id: string) => {
      await adminApi.DELETE("/plans/{id}", {params: {path: {id}}});
    },
    onSuccess: refresh,
  });
}

export function useMakeDefaultPlan() {
  const refresh = useRefreshPlans();
  return useMutation({
    mutationFn: async (id: string) => required(await adminApi.POST("/plans/{id}:make-default", {params: {path: {id}}})),
    onSuccess: refresh,
  });
}

/** The maxima of 7.3 (D31), the ones the contract states: a plan above one is `validation_failed`, so the form holds its field to them. */
export const PLAN_LIMIT_MAX = {
  max_profiles: 1000,
  max_endpoints: 10000,
  max_clients_per_endpoint: 10000,
  max_authorized_ips: 800,
  max_api_tokens: 100,
  max_rules_per_request: 10000,
  max_rules_per_profile: 10000,
  max_wildcards_per_profile: 10000,
  max_realtime_sessions: 20,
  max_publishes_per_hour: 3600,
  max_ip_claims: 256,
  max_log_rows_per_day: 500_000_000,
} as const;

/** At most 50 plans (D31). */
export const PLANS_MAX = 50;
