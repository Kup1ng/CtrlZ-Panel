import {queryOptions, useQuery} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";

// P6 catalogue, p6-catalog 15.2 and 16.3: the public list of where the panel's data comes from, over the generated client (`GET /catalog/data-sources`
// is in `panel.d.ts` since A1). The list names no tenant, and no list of names: only the sources, their licences and the notices the licences ask
// for (a source's address is shown as text, never as a link).

/**
 * One source: `name` is the source id, `address_text` where it is fetched from as text, `licence` its short name, `notice` the words the licence
 * asks us to show (empty when it asks for none), `version` the month or release in use and `updated_at` when that version was taken.
 */
export type DataSource = components["schemas"]["CatalogDataSource"];
export type DataSources = components["schemas"]["CatalogDataSources"];

export const dataSourcesKeys = {all: ["catalog", "data-sources"] as const};

export const dataSourcesQueryOptions = () =>
  queryOptions({
    queryKey: dataSourcesKeys.all,
    queryFn: async ({signal}) => required(await api.GET("/catalog/data-sources", {signal})),
    // The list moves once a month at most, so a minute of staleness is plenty and no poll keeps a session open for it.
    staleTime: 60_000,
    retry: shouldRetry,
  });

export const useDataSources = () => useQuery(dataSourcesQueryOptions());
