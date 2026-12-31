"use client";

import type {AnalyticsTop, StatsScope} from "@ctrlz/api-client/hooks/analytics.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {categoryGroups, type CategoryGroupId} from "./adapt.ts";
import {categoryNameKey} from "./categoryNames.ts";
import {RankedList, type RankedRow} from "./RankedList.tsx";
import type {Chip} from "./statsModel.ts";
import {TopTabs, type TopTab} from "./TopTabs.tsx";

// Traffic Categories (spec p5-analytics 8.5, 6.6): horizontal bars of the four groups, each group opening to its categories, ascending or
// descending. A category row refines the page; a group row only opens, because a group is a way to read the categories and not a filter.

function Groups({top, order, onRefine}: {top: AnalyticsTop; order: "desc" | "asc"; onRefine: (chip: Chip) => void}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const [open, setOpen] = useState<ReadonlySet<CategoryGroupId>>(new Set());
  const groups = categoryGroups(top, order);
  const max = groups.reduce((m, g) => Math.max(m, g.queries), 0);
  const toggle = (group: CategoryGroupId) =>
    setOpen((cur) => {
      const next = new Set(cur);
      if (!next.delete(group)) next.add(group);
      return next;
    });
  return (
    <ul className="flex flex-col gap-1" data-testid="category-groups">
      {groups.map((g) => {
        const name = t(`stats.categories.group.${g.group}`);
        const isOpen = open.has(g.group);
        const rows: RankedRow[] = g.categories.map((c) => {
          const key = categoryNameKey(c.id);
          const label = key ? t(key) : t("categoryName.unknown", {id: format.number(c.id)});
          return {key: String(c.id), label, name: label, queries: c.queries, share: c.share, chip: {kind: "category", value: String(c.id)}};
        });
        return (
          <li key={g.group} data-group={g.group}>
            <button
              type="button"
              aria-expanded={isOpen}
              aria-label={isOpen ? t("stats.categories.close", {group: name}) : t("stats.categories.open", {group: name})}
              className="hover:bg-default/50 flex min-h-11 w-full flex-col gap-1 rounded-(--radius) px-2 py-1.5 text-start outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)]"
              onClick={() => toggle(g.group)}
            >
              <span className="flex items-center gap-2 text-sm">
                {/* The chevron points to the end of the line when closed and down when open, in both directions. */}
                <Icon name="chevron" className={`text-muted size-4 shrink-0 transition-transform motion-reduce:transition-none ${isOpen ? "rotate-90" : "rtl:rotate-180"}`} />
                <span className="min-w-0 flex-1 truncate">{name}</span>
                <span className="text-muted text-xs tabular-nums">{format.number(g.queries)}</span>
              </span>
              <span aria-hidden className="bg-default h-2 overflow-hidden rounded-full">
                <span className="bg-accent block h-full rounded-full" style={{width: `${max > 0 ? Math.max(2, (g.queries / max) * 100) : 0}%`}} />
              </span>
            </button>
            {isOpen ? (
              <div className="ms-6 mt-1">
                <RankedList rows={rows} label={name} onRefine={onRefine} />
              </div>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

export function CategoriesCard({scope, fullOnly, onRefine}: {scope: StatsScope; fullOnly?: boolean; onRefine: (chip: Chip) => void}) {
  const t = useTranslations("analytics");
  const tabs: TopTab[] = [
    {id: "most", label: t("stats.categories.most"), by: "category", sort: "desc", limit: 100},
    {id: "least", label: t("stats.categories.least"), by: "category", sort: "asc", limit: 100},
  ];
  return (
    <TopTabs
      testId="stats-categories"
      title={t("stats.categories.title")}
      ariaLabel={t("stats.categories.order")}
      tabs={tabs}
      scope={scope}
      empty={t("stats.categories.empty")}
      rawNote={fullOnly ? <p className="text-muted text-xs">{t("full_only")}</p> : undefined}
      body={(top, tab) => <Groups top={top} order={tab.sort === "asc" ? "asc" : "desc"} onRefine={onRefine} />}
    />
  );
}
