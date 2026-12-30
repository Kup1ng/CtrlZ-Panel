"use client";

import {useCatalogStatus} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {Tabs} from "@heroui/react";
import {useSearchParams} from "next/navigation";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {urlWith} from "../../dialog/useUrlDialog.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {CATALOG_TABS, tabOf, type CatalogTab} from "./catalogParts.ts";
import {ChangesTab} from "./ChangesTab.tsx";
import {CoverageTab} from "./CoverageTab.tsx";
import {FiltersTab} from "./FiltersTab.tsx";
import {GeoipTab} from "./GeoipTab.tsx";
import {ListsTab} from "./ListsTab.tsx";
import {ServicesTab} from "./ServicesTab.tsx";
import {StatusTab} from "./StatusTab.tsx";

// p6-catalog 16.1, the admin catalogue at `/catalog` (P1 admin style, no wireframe note, D46). Seven tabs, one for each of the spec's: Status, Changes
// to confirm, Filters, Services, Iranian lists, GeoIP and Coverage. The tab is `?tab=`, replaced and not pushed, so a link opens it and Back leaves the
// page. Only the open tab asks the API for anything, so the page does not make seven reads for one look. The page header's search belongs to the two
// tabs that list things by name (Services, Iranian lists) and is cleared when the tab changes, so a query typed for one list never hides rows of another.
// Every text is in the namespace `catalog`; names of domains and addresses are in `<Tech>`, so they stay left to right in Persian.

const SEARCH_TABS: readonly CatalogTab[] = ["services", "lists"];

export function CatalogPage() {
  const t = useTranslations("catalog");
  const tab = tabOf(useSearchParams().get("tab"));
  const [q, setQ] = useState("");
  const status = useCatalogStatus();
  const held = status.data?.held_count ?? 0;
  const select = (next: CatalogTab) => {
    setQ("");
    window.history.replaceState(null, "", urlWith(window.location.href, "tab", next === "status" ? null : next));
  };
  const searching = SEARCH_TABS.includes(tab);

  return (
    <>
      <PageHeader
        icon="services"
        title={t("pages.catalog.title")}
        subtitle={t("pages.catalog.subtitle")}
        {...(searching ? {onSearch: setQ, searchValue: q, searchPlaceholder: t(tab === "services" ? "services.searchPlaceholder" : "lists.searchPlaceholder")} : {})}
      />
      <Tabs selectedKey={tab} onSelectionChange={(key) => select(tabOf(String(key)))} className="w-full">
        <Tabs.ListContainer className="overflow-x-auto">
          <Tabs.List aria-label={t("tabs.label")}>
            {CATALOG_TABS.map((id) => (
              <Tabs.Tab key={id} id={id} data-testid={`catalog-tab-${id}`}>
                {id === "changes" && held > 0 ? t("tabs.changesCount", {count: held}) : t(`tabs.${id}`)}
                <Tabs.Indicator />
              </Tabs.Tab>
            ))}
          </Tabs.List>
        </Tabs.ListContainer>
        {CATALOG_TABS.map((id) => (
          <Tabs.Panel key={id} id={id} className="pt-6">
            {tab === id ? <TabBody tab={id} q={q} onClearQuery={() => setQ("")} onOpenTab={select} /> : null}
          </Tabs.Panel>
        ))}
      </Tabs>
    </>
  );
}

function TabBody({tab, q, onClearQuery, onOpenTab}: {tab: CatalogTab; q: string; onClearQuery: () => void; onOpenTab: (tab: CatalogTab) => void}) {
  switch (tab) {
    case "status":
      return <StatusTab onOpenTab={onOpenTab} />;
    case "changes":
      return <ChangesTab />;
    case "filters":
      return <FiltersTab />;
    case "services":
      return <ServicesTab q={q} onClearQuery={onClearQuery} />;
    case "lists":
      return <ListsTab q={q} />;
    case "geoip":
      return <GeoipTab />;
    case "coverage":
      return <CoverageTab />;
  }
}
