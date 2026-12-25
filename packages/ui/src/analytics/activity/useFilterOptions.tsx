"use client";

import {useClients} from "@ctrlz/api-client/hooks/clients.ts";
import {LOG_ACTIONS, LOG_PROTOCOLS, LOG_RCODES} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {useCatalogFilters} from "@ctrlz/api-client/hooks/filters.ts";
import {profileLocationsQuery, useProfiles} from "@ctrlz/api-client/hooks/profiles.ts";
import {useCatalogServices} from "@ctrlz/api-client/hooks/services.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Flag} from "@ctrlz/icons/Flag.tsx";
import {useQueries} from "@tanstack/react-query";
import {useLocale, useTranslations} from "next-intl";
import {useEffect, useMemo} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useAllEndpoints} from "../../endpoints/useAllEndpoints.ts";
import {catalogName} from "../../profiles/filtersModel.ts";
import type {FilterOption} from "./FilterMenu.tsx";
import {QTYPES} from "./logModel.ts";

// The options of the menus of the Activity Log toolbar (spec p5-analytics 8.7). The Endpoints come from the Endpoint list and the clients from
// the one Endpoint that is ticked; the actions, protocols, response codes and record types are fixed lists; the filters, services and locations
// come from the catalogue and the profiles, and they are named by the wire id that the log rows carry (`filter:12`, `service:7`, the location's
// number). The Location menu reads the locations of every profile, and does so only when its menu is first opened.

/** The most pages of clients that the Client menu reads: 100 clients a page, so 500 clients, enough to pick from with the search. */
const CLIENT_PAGES = 5;

export function useFilterOptions(options: {endpoint: readonly string[]; wantLocations: boolean}) {
  const t = useTranslations("analytics");
  const p = useTranslations("profiles");
  const format = useAppFormat();
  const locale = useLocale();

  const endpoints = useAllEndpoints();
  const oneEndpoint = options.endpoint.length === 1 ? options.endpoint[0] : undefined;
  const clients = useClients(oneEndpoint);
  const {hasNextPage, isFetchingNextPage, isError, fetchNextPage} = clients;
  const pages = clients.data?.pages.length ?? 0;
  useEffect(() => {
    if (oneEndpoint && hasNextPage && !isFetchingNextPage && !isError && pages < CLIENT_PAGES) void fetchNextPage();
  }, [oneEndpoint, hasNextPage, isFetchingNextPage, isError, pages, fetchNextPage]);

  const catalogFilters = useCatalogFilters();
  const catalogServices = useCatalogServices();
  const profiles = useProfiles({enabled: options.wantLocations});
  const locationQueries = useQueries({queries: (options.wantLocations ? (profiles.data ?? []) : []).map((profile) => profileLocationsQuery(profile.id))});
  const locationData = locationQueries.map((q) => q.data);

  const modeName = (mode: string) => (p.has(`filters.modes.${mode}.name` as never) ? p(`filters.modes.${mode}.name` as never) : mode);

  const built = useMemo(() => {
    const action: FilterOption[] = LOG_ACTIONS.map((a) => ({id: a, label: t(`log.action.${a}`), textValue: t(`log.action.${a}`)}));
    const protocol: FilterOption[] = LOG_PROTOCOLS.map((id) => ({id, label: t(`stats.security.protocol.${id}`), textValue: t(`stats.security.protocol.${id}`)}));
    const rcode: FilterOption[] = LOG_RCODES.map((id) => {
      const text = id === "other" ? t("log.rcode.other") : id;
      return {id, label: id === "other" ? text : <Tech>{id}</Tech>, textValue: text};
    });
    const qtype: FilterOption[] = QTYPES.map((q) => ({id: String(q.id), label: <Tech>{q.name}</Tech>, textValue: q.name}));
    const filter: FilterOption[] = (catalogFilters.data ?? [])
      .filter((f) => f.wire_id !== undefined)
      .map((f) => {
        const name = catalogName(f, locale);
        // A filter with several modes shows their names under it, and the search finds it by either.
        const description = f.modes.length > 1 ? f.modes.map((m) => modeName(m.mode)).join(" / ") : undefined;
        return {id: String(f.wire_id), label: name, textValue: name, description};
      });
    const service: FilterOption[] = (catalogServices.data?.services ?? [])
      .filter((s) => s.wire_id !== undefined)
      .map((s) => {
        const name = catalogName(s, locale);
        return {id: String(s.wire_id), label: name, textValue: name};
      });
    return {action, protocol, rcode, qtype, filter, service};
    // The language and the catalogue are the inputs; `modeName` and `t` follow the language.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [catalogFilters.data, catalogServices.data, locale]);

  const seen = new Set<number>();
  const location: FilterOption[] = [];
  for (const set of locationData) {
    for (const l of set?.locations ?? []) {
      if (l.wire_id === undefined || seen.has(l.wire_id)) continue;
      seen.add(l.wire_id);
      const country = l.country ? format.regionName(l.country) : "";
      const name = [country, l.city ?? l.label ?? ""].filter(Boolean).join(", ") || t("log.info.locationNumber", {number: format.number(l.wire_id)});
      location.push({
        id: String(l.wire_id),
        label: (
          <span className="inline-flex items-center gap-1.5">
            {l.country ? <Flag code={l.country} /> : null}
            <span>{name}</span>
          </span>
        ),
        textValue: name,
      });
    }
  }

  const endpointOptions: FilterOption[] = endpoints.endpoints.map((e) => ({id: e.id, label: e.name, textValue: e.name}));
  const clientOptions: FilterOption[] = clients.clients.map((c) => {
    const name = c.alias ?? c.label;
    return {id: c.id, label: name, textValue: `${name} ${c.label}`, description: c.alias ? c.label : undefined};
  });

  return {
    endpoint: {options: endpointOptions, isLoading: endpoints.loading},
    client: {options: clientOptions, isLoading: oneEndpoint !== undefined && clients.isPending},
    action: {options: built.action, isLoading: false},
    protocol: {options: built.protocol, isLoading: false},
    rcode: {options: built.rcode, isLoading: false},
    qtype: {options: built.qtype, isLoading: false},
    filter: {options: built.filter, isLoading: catalogFilters.isPending},
    service: {options: built.service, isLoading: catalogServices.isPending},
    location: {options: location, isLoading: options.wantLocations && (profiles.isPending || locationQueries.some((q) => q.isPending))},
  };
}
