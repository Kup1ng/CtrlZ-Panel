"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import type {Chip} from "./statsModel.ts";

// One list of the Statistics page: a row has a name, its count, a bar against the largest row, and on hover or focus the Refine button (and, for
// a domain, "Add custom rule"). The buttons stay in the page for a keyboard and a screen reader, and show always where there is no hover
// (a phone). A row that cannot refine (an "other" row) has none.

export type RankedRow = {
  key: string;
  label: ReactNode;
  /** The name as plain text, for the buttons' accessible names. */
  name: string;
  queries: number;
  share: number;
  /** The count of the equal period before, with the sort Trending. */
  previous?: number;
  deleted?: boolean;
  chip: Chip | null;
  /** A domain row can start a custom rule. */
  domain?: string;
};

export function RankedList({rows, label, onRefine, onAddRule}: {rows: readonly RankedRow[]; label: string; onRefine?: (chip: Chip) => void; onAddRule?: (domain: string) => void}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const max = rows.reduce((m, r) => Math.max(m, r.queries), 0);
  return (
    <ol aria-label={label} className="flex flex-col gap-0.5" data-testid="ranked-list">
      {rows.map((row) => (
        <li key={row.key} className="group hover:bg-default/50 focus-within:bg-default/50 flex flex-col gap-1 rounded-(--radius) px-2 py-1.5" data-row={row.key}>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {/* A domain row can start a rule, so its name wraps: cutting it would take the end away. Other names are cut as before. */}
            <span className={["min-w-0 flex-1 basis-32 text-sm", row.domain ? "" : "truncate"].filter(Boolean).join(" ")} title={row.name}>
              {row.label}
              {row.deleted ? <span className="text-muted ms-1.5 text-xs">{t("stats.list.deleted")}</span> : null}
            </span>
            <span className="text-muted flex items-baseline gap-2 text-xs tabular-nums">
              {row.previous !== undefined ? <span>{t("kpi.previous", {value: format.number(row.previous)})}</span> : null}
              <span className="text-foreground text-sm">{format.number(row.queries)}</span>
              <span aria-hidden>{format.number(row.share, {style: "percent", maximumFractionDigits: 0})}</span>
            </span>
            <span className="flex items-center gap-1 opacity-0 transition-opacity motion-reduce:transition-none group-focus-within:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100">
              {row.chip && onRefine ? (
                <Button size="sm" variant="ghost" aria-label={t("stats.refine.aria", {name: row.name})} onPress={() => onRefine(row.chip!)}>
                  {t("stats.refine.button")}
                </Button>
              ) : null}
              {row.domain && onAddRule ? (
                <Button size="sm" variant="ghost" aria-label={t("stats.refine.addRuleAria", {domain: row.domain})} onPress={() => onAddRule(row.domain!)}>
                  {t("stats.refine.addRule")}
                </Button>
              ) : null}
            </span>
          </div>
          <span aria-hidden className="bg-default h-1 overflow-hidden rounded-full">
            <span className="bg-accent block h-full rounded-full" style={{width: `${max > 0 ? Math.max(2, (row.queries / max) * 100) : 0}%`}} />
          </span>
        </li>
      ))}
    </ol>
  );
}
