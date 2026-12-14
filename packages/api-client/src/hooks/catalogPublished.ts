import {skipToken, useQuery, type QueryClient} from "@tanstack/react-query";

import {catalogKeys} from "./profileKeys.ts";

// D99. Whether a service catalogue is current, as the lists of a profile's services and filters say. It is one fact for the whole panel, so it
// has one cache entry, written by those two lists as they arrive (they cache arrays, which the optimistic writes edit in place) and read here.
// `undefined` is "not heard yet": a screen shows the notice only for `false`.

/** Records the flag a list answered with. A response from an older server has none, and leaves the entry alone. */
export function notePublished(client: QueryClient, published: boolean | undefined): void {
  if (published !== undefined) client.setQueryData(catalogKeys.published, published);
}

/** `true` when a catalogue is current, `false` when none is (what the tenant saved acts on nothing yet), `undefined` before any list was read. */
export function useCatalogPublished(): boolean | undefined {
  return useQuery<boolean>({queryKey: catalogKeys.published, queryFn: skipToken, staleTime: Infinity}).data;
}
