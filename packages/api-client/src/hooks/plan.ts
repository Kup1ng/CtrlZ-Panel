import {queryOptions, useQuery} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";

// p7-admin-ops 7.4. Plan and usage in Account: `GET /account/plan`, a route of its own because `GET /account/limits` is read often and needs no counts.
// `used` is one statement under RLS, so no number of another tenant can be in it; `per` names the largest parent of a per-parent limit.

export type AccountPlan = components["schemas"]["AccountPlan"];
export type PlanLimit = components["schemas"]["PlanLimit"];

/** The fixed order of the section (7.4): the twelve keys of `Limits`, as the API sends them. */
export const accountPlanKeys = {all: ["account", "plan"] as const};

export const accountPlanQueryOptions = () =>
  queryOptions({
    queryKey: accountPlanKeys.all,
    queryFn: async ({signal}) => required(await api.GET("/account/plan", {signal})),
    // A count that moved a minute ago is still true enough; the section is read when the page opens, and a 422 `exceeded` link lands here on a fresh read.
    staleTime: 30_000,
    retry: shouldRetry,
  });

export function useAccountPlan() {
  return useQuery(accountPlanQueryOptions());
}
