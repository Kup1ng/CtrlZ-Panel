import {queryOptions, useQuery} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import {shouldRetry} from "../queryDefaults.ts";

// P6 catalogue, p6-catalog 15.2 and 16.3: the public list of where the panel's data comes from. A1 builds `GET /catalog/data-sources` and the generated
// `panel.d.ts` holds no such path yet, so the call goes through this one cast, typed on both sides by the shape below. When the route lands in the
// OpenAPI document the cast goes and the call is an ordinary typed one. The list names no tenant, and no list of names: only the sources, their
// licences and the notices the licences ask for (a source's address is shown as text, never as a link).

export type DataSource = {
  /** The source's name as the licence names it. */
  name: string;
  /** Where it is fetched from, as text. */
  address_text: string;
  /** The licence, by its short name. */
  licence: string;
  /** The notice the licence asks us to show; empty when it asks for none. */
  notice: string;
  /** The version or month of the data in use, from `catalog_public_sources`. */
  version: string;
  updated_at: string;
};
export type DataSources = {sources: DataSource[]};

type Seam = {GET(path: string, init?: {signal?: AbortSignal}): Promise<{data?: unknown}>};
const seam = api as unknown as Seam;

export const dataSourcesKeys = {all: ["catalog", "data-sources"] as const};

export const dataSourcesQueryOptions = () =>
  queryOptions({
    queryKey: dataSourcesKeys.all,
    queryFn: async ({signal}) => required(await seam.GET("/catalog/data-sources", {signal})) as DataSources,
    // The list moves once a month at most, so a minute of staleness is plenty and no poll keeps a session open for it.
    staleTime: 60_000,
    retry: shouldRetry,
  });

export const useDataSources = () => useQuery(dataSourcesQueryOptions());
