"use client";

import type {AnalyticsTop, StatsAction, StatsScope} from "@ctrlz/api-client/hooks/analytics.ts";
import {Tabs} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {DbipCredit} from "../data/DbipCredit.tsx";
import {geoRows} from "./adapt.ts";
import {CountryList, WorldMap} from "./GeoView.tsx";
import {RankedList} from "./RankedList.tsx";
import {chipOf, type Chip, type ChipKind} from "./statsModel.ts";
import {TopTabs, useRowsOf, type TopTab} from "./TopTabs.tsx";

// The cards of the Statistics page that are a list with tabs (spec p5-analytics 8.5): Endpoints (or Clients once one Endpoint is refined), the
// four cards under Blocked, Bypassed and Redirected, and Geography. Each holds its own tab and its own query.

type Refine = {onRefine: (chip: Chip) => void};

export function EndpointsCard({scope, clients, fullOnly, onRefine, onItems}: {scope: StatsScope; clients: boolean; fullOnly?: boolean; onItems?: (top: AnalyticsTop) => void} & Refine) {
  const t = useTranslations("analytics");
  const rowsOf = useRowsOf();
  const by = clients ? "client" : "endpoint";
  const tabs: TopTab[] = [
    {id: "trending", label: t("stats.endpoints.trending"), by, sort: "trending"},
    {id: "top", label: t("stats.endpoints.top"), by, sort: "desc"},
    {id: "bottom", label: t("stats.endpoints.bottom"), by, sort: "asc"},
  ];
  return (
    // A new `key` for each kind, so Endpoints and Clients do not share a selected tab or a cached list.
    <TopTabs
      key={by}
      testId="stats-endpoints"
      title={clients ? t("stats.endpoints.clientsTitle") : t("stats.endpoints.title")}
      ariaLabel={t("stats.endpoints.tabs")}
      tabs={tabs}
      scope={scope}
      empty={clients ? t("stats.endpoints.clientsEmpty") : t("stats.endpoints.empty")}
      rawNote={fullOnly ? <p className="text-muted text-xs">{t("full_only")}</p> : undefined}
      onItems={onItems}
      body={(top, tab) => <RankedList rows={rowsOf(by, top)} label={tab.label} onRefine={onRefine} />}
    />
  );
}

const ACTIONS: readonly {id: "blocked" | "bypassed" | "redirected"; action: StatsAction}[] = [
  {id: "blocked", action: "block"},
  {id: "bypassed", action: "bypass"},
  {id: "redirected", action: "redirect"},
];

function ActivityCard({kind, by, title, scope, action, note, onRefine, onAddRule}: {kind: string; by: "filter" | "service" | "domain" | "rule"; title: string; scope: StatsScope; action: StatsAction; note?: string} & Refine & {onAddRule?: (domain: string) => void}) {
  const t = useTranslations("analytics");
  const rowsOf = useRowsOf();
  const tabs: TopTab[] = [
    {id: "most", label: t("stats.activity.most"), by, sort: "desc"},
    {id: "least", label: t("stats.activity.least"), by, sort: "asc"},
  ];
  return (
    <TopTabs
      testId={`stats-${kind}`}
      title={title}
      ariaLabel={t("stats.activity.order")}
      tabs={tabs}
      scope={scope}
      action={action}
      empty={t("stats.activity.empty")}
      note={note ? <p className="text-muted text-xs">{note}</p> : undefined}
      body={(top, tab) => <RankedList rows={rowsOf(by, top)} label={`${title}: ${tab.label}`} onRefine={onRefine} onAddRule={by === "domain" ? onAddRule : undefined} />}
    />
  );
}

/**
 * Blocked, Bypassed and Redirected, each with the same four cards (spec 8.5). `fullOnly` says that no Endpoint is Full: filters, services and
 * rules (`agg_reason`) and domains do not work at Some, and each of the four cards says so (3.6).
 */
export function ActivityTabs({scope, fullOnly, onRefine, onAddRule}: {scope: StatsScope; fullOnly: boolean; onAddRule?: (domain: string) => void} & Refine) {
  const t = useTranslations("analytics");
  const [selected, setSelected] = useState<string>("blocked");
  const names = {blocked: t("series.blocked"), bypassed: t("series.bypassed"), redirected: t("series.redirected")};
  const note = fullOnly ? t("full_only") : undefined;
  return (
    <Tabs selectedKey={selected} onSelectionChange={(key) => setSelected(String(key))} className="w-full" data-testid="stats-activity">
      <Tabs.ListContainer className="overflow-x-auto">
        <Tabs.List aria-label={t("stats.activity.tabs")}>
          {ACTIONS.map(({id}) => (
            <Tabs.Tab key={id} id={id} data-testid={`activity-tab-${id}`}>
              {names[id]}
              <Tabs.Indicator />
            </Tabs.Tab>
          ))}
        </Tabs.List>
      </Tabs.ListContainer>
      {ACTIONS.map(({id, action}) => (
        <Tabs.Panel key={id} id={id} className="pt-3">
          <div className="grid gap-4 lg:grid-cols-2">
            <ActivityCard kind={`${id}-filters`} by="filter" title={t("stats.activity.filters")} scope={scope} action={action} note={note} onRefine={onRefine} />
            <ActivityCard kind={`${id}-services`} by="service" title={t("stats.activity.services")} scope={scope} action={action} note={note} onRefine={onRefine} />
            <ActivityCard kind={`${id}-domains`} by="domain" title={t("stats.activity.domains")} scope={scope} action={action} note={note} onRefine={onRefine} onAddRule={onAddRule} />
            <ActivityCard kind={`${id}-rules`} by="rule" title={t("stats.activity.rules")} scope={scope} action={action} note={note} onRefine={onRefine} />
          </div>
        </Tabs.Panel>
      ))}
    </Tabs>
  );
}

const GEO_TABS: readonly {id: "sources" | "destinations" | "networkSources" | "networkDestinations"; by: TopTab["by"]; chip: ChipKind; map: boolean}[] = [
  {id: "sources", by: "source_country", chip: "source_country", map: true},
  {id: "destinations", by: "destination_country", chip: "destination_country", map: true},
  {id: "networkSources", by: "source_network", chip: "source_network", map: false},
  {id: "networkDestinations", by: "destination_network", chip: "destination_network", map: false},
];

/** Geography: a list on every tab and the map on the two country tabs. The list is the full answer and the map its picture (8.5). */
export function GeographyCard({scope, chips, fullOnly, onRefine}: {scope: StatsScope; chips: readonly Chip[]; fullOnly?: boolean} & Refine) {
  const t = useTranslations("analytics");
  const rowsOf = useRowsOf();
  const tabs: TopTab[] = GEO_TABS.map((g) => ({id: g.id, label: t(`stats.geo.${g.id}`), by: g.by, sort: "desc", limit: 100}));
  return (
    <TopTabs
      testId="stats-geography"
      title={t("stats.geo.title")}
      ariaLabel={t("stats.geo.tabs")}
      tabs={tabs}
      scope={scope}
      empty={t("stats.geo.empty")}
      // The geography tables are written at Full only (3.6), so with no Full Endpoint every tab is empty for that reason and no other.
      note={fullOnly ? <p className="text-muted text-xs">{t("full_only")}</p> : undefined}
      body={(top, tab) => {
        const geo = GEO_TABS.find((g) => g.id === tab.id)!;
        if (!geo.map) {
          // The names of networks are the ASN file's (DB-IP, 10.2): the credit is shown while a row carries one, not when every row is a bare number.
          return (
            <>
              <RankedList rows={rowsOf(geo.by, top)} label={tab.label} onRefine={onRefine} />
              {top.items.some((item) => item.label) ? <DbipCredit className="mt-2" /> : null}
            </>
          );
        }
        const rows = geoRows(top);
        const selected = chipOf(chips, geo.chip)?.value ?? null;
        const pick = (code: string) => onRefine({kind: geo.chip, value: code.toUpperCase()});
        return (
          <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(14rem,20rem)]" data-testid="geo-view">
            <WorldMap rows={rows} selected={selected} onSelect={pick} />
            <div className="max-h-96 overflow-y-auto">
              <CountryList rows={rows} selected={selected} onSelect={pick} />
            </div>
          </div>
        );
      }}
    />
  );
}
