import {useQuery, type QueryClient} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";

// P5 7.1 and 8.8. `PUT /account/retention` answers the pair it saved; the pair is read from `GET /analytics/status` (8.2, the `retention`
// member), which the package of the Statistics page builds. Until that route is in the generated types the read goes through a narrow
// view of the client, so the seam is one function and nothing else here knows the route is new. The read is only made when the editor of
// the row is open (`enabled`), because the page itself shows no number from it.

export type Retention = components["schemas"]["Retention"];

export const retentionKeys = {all: ["analytics", "retention"] as const};

type StatusRead = {
  GET(path: "/analytics/status", init: {signal?: AbortSignal}): Promise<{data?: {retention: Retention}}>;
};

export async function readRetention(signal?: AbortSignal): Promise<Retention> {
  const status = required(await (api as unknown as StatusRead).GET("/analytics/status", {signal}));
  return status.retention;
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
