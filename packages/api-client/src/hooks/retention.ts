import {useQuery, type QueryClient} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";

// P5 7.1 and 8.8. `PUT /account/retention` answers the pair it saved; the pair is read from `GET /analytics/status` (8.2, the `retention` member).
// The read is only made when the editor of the row is open (`enabled`), because the page itself shows no number from it.

export type Retention = components["schemas"]["Retention"];

export const retentionKeys = {all: ["analytics", "retention"] as const};

// The status document words the pair as plain numbers, while the tenants table holds only these values (its CHECK) and `PUT /account/retention`
// takes only these. A value outside them is a server that broke its own rule, so the read fails like any other bad answer and the row shows
// its retry, rather than showing a select with nothing chosen.
const RAW_DAYS: readonly Retention["raw_days"][] = [1, 3, 7, 30];
const AGGREGATE_MONTHS: readonly Retention["aggregate_months"][] = [1, 3, 6, 12];

export async function readRetention(signal?: AbortSignal): Promise<Retention> {
  const {retention} = required(await api.GET("/analytics/status", {signal}));
  const raw_days = RAW_DAYS.find((n) => n === retention.raw_days);
  const aggregate_months = AGGREGATE_MONTHS.find((n) => n === retention.aggregate_months);
  if (raw_days === undefined || aggregate_months === undefined) throw new Error("analytics status holds a retention outside the allowed values");
  return {raw_days, aggregate_months};
}

export function useRetention({enabled}: {enabled: boolean}) {
  return useQuery({
    queryKey: retentionKeys.all,
    queryFn: ({signal}) => readRetention(signal),
    enabled,
    // The page must show what is stored, never a copy that another tab has since changed: it is read again each time the editor opens.
    staleTime: 0,
    gcTime: 0,
  });
}

/** After a save: the answer is the stored pair, and a Statistics page that holds the status reads it again. */
export function putRetention(queryClient: QueryClient, retention: Retention) {
  queryClient.setQueryData(retentionKeys.all, retention);
  void queryClient.invalidateQueries({queryKey: ["analytics"]});
}
