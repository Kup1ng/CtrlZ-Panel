"use client";

import type {PreviewItem, PreviewOutcome} from "@ctrlz/api-client/hooks/preview.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip, SearchField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {MiniSelect} from "../rules/MiniSelect.tsx";
import {canAddRule, matchItems, PAGE_ROWS, PREVIEW_SORTS, qtypeLabel, sortItems, type PreviewSort} from "./previewModel.ts";

// The changed names of a preview (spec p5-analytics 9.2, T-152): a search, a sort, and for each name what it does now and after, its queries and
// Add rule, which hands the name to P2's rule dialog. The server sends at most 2,000 names; they are shown 100 at a time so a phone does not
// build a list of 2,000 rows at once.

const TONE: Record<PreviewOutcome["action"], string> = {block: "text-(--danger-text)", bypass: "text-(--success-text)", redirect: "text-foreground"};

/** The word of what a mode does with a name: the three series words of the statistics kit, so a page never says "Block" here and "Blocked" there. */
function useOutcomeWord(): (outcome: PreviewOutcome) => string {
  const a = useTranslations("analytics");
  return (o) => (o.action === "block" ? a("series.blocked") : o.action === "bypass" ? a("series.bypassed") : a("series.redirected"));
}

function Outcome({outcome, word}: {outcome: PreviewOutcome; word: string}) {
  return <span className={["text-sm font-medium", TONE[outcome.action]].join(" ")}>{word}</span>;
}

function Row({item, canAdd, onAddRule}: {item: PreviewItem; canAdd: boolean; onAddRule: (name: string) => void}) {
  const t = useTranslations("profiles");
  const word = useOutcomeWord();
  const addable = canAddRule(item);
  return (
    <li className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center sm:gap-3" data-testid="preview-row">
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <p className="text-sm break-all">
          <Tech>{item.name}</Tech> <span className="text-muted text-xs">{qtypeLabel(item.qtype)}</span>
        </p>
        <p className="text-muted flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          <span>{t("filters.preview.list.queries", {count: item.queries})}</span>
          {item.approximate ? (
            <Chip size="sm" variant="soft">
              <Chip.Label>{t("filters.preview.list.approximate")}</Chip.Label>
            </Chip>
          ) : null}
        </p>
      </div>
      <div className="flex items-center justify-between gap-3 sm:justify-end">
        <span className="flex items-center gap-1.5" aria-label={t("filters.preview.list.change", {before: word(item.before), after: word(item.after)})} role="group">
          <Outcome outcome={item.before} word={word(item.before)} />
          <Icon name="chevron" flip className="text-muted size-3.5" />
          <Outcome outcome={item.after} word={word(item.after)} />
        </span>
        {addable ? (
          <Button size="sm" variant="secondary" isDisabled={!canAdd} aria-label={t("filters.preview.list.addRuleAria", {name: item.name})} onPress={() => onAddRule(item.name)}>
            <Icon name="plus" className="size-4" />
            {t("filters.preview.list.addRule")}
          </Button>
        ) : (
          <span className="text-muted max-w-40 text-xs">{t("filters.preview.list.noRule")}</span>
        )}
      </div>
    </li>
  );
}

export function PreviewList({items, truncated, canAdd, onAddRule}: {items: readonly PreviewItem[]; truncated: boolean; canAdd: boolean; onAddRule: (name: string) => void}) {
  const t = useTranslations("profiles");
  const format = useAppFormat();
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<PreviewSort>("queries");
  const [pages, setPages] = useState(1);
  const matched = sortItems(matchItems(items, query), sort);
  const shown = matched.slice(0, pages * PAGE_ROWS);
  return (
    <section aria-label={t("filters.preview.list.title")} className="flex flex-col gap-2" data-testid="preview-list">
      <div className="flex flex-wrap items-center gap-2">
        <SearchField
          aria-label={t("filters.preview.list.search")}
          value={query}
          onChange={(next) => {
            setQuery(next);
            setPages(1);
          }}
          className="min-w-40 flex-1"
        >
          <SearchField.Group>
            <SearchField.SearchIcon>
              <Icon name="search" className="size-4" />
            </SearchField.SearchIcon>
            <SearchField.Input placeholder={t("filters.preview.list.search")} />
            <SearchField.ClearButton />
          </SearchField.Group>
        </SearchField>
        <MiniSelect
          label={t("filters.preview.list.sort")}
          value={sort}
          onChange={(next) => setSort(next === "name" ? "name" : "queries")}
          options={PREVIEW_SORTS.map((s) => ({id: s, label: t(`filters.preview.list.sorts.${s}`), textValue: t(`filters.preview.list.sorts.${s}`)}))}
          className="w-44 max-w-full"
        />
      </div>
      <p className="text-muted text-xs" role="status">
        {t("filters.preview.list.count", {shown: format.number(shown.length), total: format.number(matched.length)})}
      </p>
      {matched.length === 0 ? (
        <p className="text-muted py-6 text-center text-sm">{t("filters.preview.list.empty")}</p>
      ) : (
        <ul className="divide-separator flex flex-col divide-y" aria-label={t("filters.preview.list.title")}>
          {shown.map((item) => (
            <Row key={`${item.name}:${item.qtype}`} item={item} canAdd={canAdd} onAddRule={onAddRule} />
          ))}
        </ul>
      )}
      {shown.length < matched.length ? (
        <Button className="self-center" size="sm" variant="tertiary" onPress={() => setPages((n) => n + 1)}>
          {t("filters.preview.list.more")}
        </Button>
      ) : null}
      {items.some((i) => i.approximate) ? (
        <p className="text-muted text-xs">
          {t("filters.preview.list.approximate")}: {t("filters.preview.list.approximateHint")}
        </p>
      ) : null}
      {truncated ? <p className="text-muted text-xs">{t("filters.preview.itemsTruncated", {count: format.number(items.length)})}</p> : null}
    </section>
  );
}
