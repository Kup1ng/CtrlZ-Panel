"use client";

import {useAnalyticsTop, type AnalyticsTop, type StatsAction, type StatsScope, type TopBy, type TopSort} from "@ctrlz/api-client/hooks/analytics.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Tabs} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useEffect, useState, type ReactNode} from "react";

import {DomainName} from "../data/DomainName.tsx";
import {PartialBadge, QueryBody, StatCard} from "./StatCard.tsx";
import type {RankedRow} from "./RankedList.tsx";
import {refineOf} from "./statsModel.ts";

// A card of one list with tabs over it (spec p5-analytics 8.5): the Endpoints card (Trending, Top, Bottom), the four cards of the Blocked,
// Bypassed and Redirected tabs (most and least), and the Geography card (Sources, Destinations and the two network lists). Each tab asks for
// its own list when it is the one in front, so a card costs one request until someone opens another tab.

export type TopTab = {id: string; label: string; by: TopBy; sort?: TopSort; limit?: number};

/** The rows of a list as the generic list draws them. The label of each kind of row is decided here, once. */
export function useRowsOf() {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  return (by: TopBy, top: AnalyticsTop): RankedRow[] =>
    top.items.map((item, i) => {
      const chip = refineOf(by, item);
      const noName = t("stats.list.noName");
      let label: ReactNode;
      let name: string;
      let domain: string | undefined;
      switch (by) {
        case "domain":
          name = item.other ? t("stats.list.other.domain") : (item.key ?? "");
          label = item.other ? name : <DomainName name={name} />;
          domain = item.other ? undefined : item.key;
          break;
        case "client":
          name = item.other ? t("stats.list.other.client") : item.label || noName;
          label = name;
          break;
        case "source_network":
        case "destination_network":
          // The organisation from the ASN names file when the api has one (p6-catalog 10.2); else the number, in the user's language.
          name = item.label || t("stats.chips.network", {number: format.number(Number(item.key))});
          // A name from the file is Latin text in a Persian line: isolated, so its order does not bend the line around it.
          label = item.label ? <bdi dir="auto">{name}</bdi> : name;
          break;
        case "source_country":
        case "destination_country":
          name = item.key && /^[A-Za-z]{2}$/.test(item.key) ? format.regionName(item.key) : item.key ?? "";
          label = name;
          break;
        default:
          name = item.label || noName;
          label = name;
      }
      return {key: item.key ?? `other:${i}`, label, name, queries: item.queries, share: item.share, previous: item.previous, deleted: item.deleted, chip, domain};
    });
}

function TabBody({tab, scope, action, body, empty, rawNote, onItems}: {tab: TopTab; scope: StatsScope; action?: StatsAction; body: (top: AnalyticsTop, tab: TopTab) => ReactNode; empty?: ReactNode; rawNote?: ReactNode; onItems?: (top: AnalyticsTop) => void}) {
  const t = useTranslations("analytics");
  const query = useAnalyticsTop(action ? {...scope, action} : scope, {by: tab.by, sort: tab.sort ?? "desc", limit: tab.limit ?? 10});
  const data = query.data;
  useEffect(() => {
    if (data && !query.isPlaceholderData) onItems?.(data);
  }, [data, query.isPlaceholderData, onItems]);
  return (
    // A trending list with no earlier period to order by is empty, and says why instead of "nothing here".
    <QueryBody query={query} isEmpty={(d) => d.items.length === 0 && d.comparable !== false} empty={empty}>
      {(top) => (
        <div className="flex flex-col gap-3">
          <PartialBadge coverage={top.coverage} />
          {/* A refine outside the table's key sends the list to the raw log, which an Endpoint at Some does not keep (3.6): say so. */}
          {rawNote && top.coverage.reasons.includes("raw_only") ? rawNote : null}
          {top.comparable === false ? (
            <p className="text-muted text-sm" data-testid="top-not-comparable">
              {t("kpi.change.incomplete")}
            </p>
          ) : (
            body(top, tab)
          )}
        </div>
      )}
    </QueryBody>
  );
}

export function TopTabs({title, tabs, scope, action, ariaLabel, body, empty, note, rawNote, testId, onItems, className}: {
  title: ReactNode;
  tabs: readonly TopTab[];
  scope: StatsScope;
  /** Makes every list of the card a list of one decision (Blocked, Bypassed or Redirected). */
  action?: StatsAction;
  ariaLabel: string;
  body: (top: AnalyticsTop, tab: TopTab) => ReactNode;
  empty?: ReactNode;
  note?: ReactNode;
  /** Shown over the list while the answer says it was read from the raw log (the reason `raw_only`): the text `full_only` of an account with no Full Endpoint. */
  rawNote?: ReactNode;
  testId: string;
  onItems?: (top: AnalyticsTop) => void;
  className?: string;
}) {
  const [selected, setSelected] = useState(tabs[0]!.id);
  const current = tabs.some((x) => x.id === selected) ? selected : tabs[0]!.id;
  return (
    <StatCard title={title} testId={testId} note={note} className={className}>
      <Tabs selectedKey={current} onSelectionChange={(key) => setSelected(String(key))} className="w-full">
        <Tabs.ListContainer className="overflow-x-auto">
          <Tabs.List aria-label={ariaLabel}>
            {tabs.map((tab) => (
              <Tabs.Tab key={tab.id} id={tab.id} data-testid={`${testId}-tab-${tab.id}`}>
                {tab.label}
                <Tabs.Indicator />
              </Tabs.Tab>
            ))}
          </Tabs.List>
        </Tabs.ListContainer>
        {tabs.map((tab) => (
          <Tabs.Panel key={tab.id} id={tab.id} className="pt-3">
            <TabBody tab={tab} scope={scope} action={action} body={body} empty={empty} rawNote={rawNote} onItems={onItems} />
          </Tabs.Panel>
        ))}
      </Tabs>
    </StatCard>
  );
}
