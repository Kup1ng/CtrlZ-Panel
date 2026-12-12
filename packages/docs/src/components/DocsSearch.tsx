"use client";

import {Link} from "@ctrlz/i18n/navigation.ts";
import type {SearchLocale} from "@ctrlz/i18n/normalize.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, SearchField} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";
import {useCallback, useState} from "react";

import {SEARCH_LOADERS} from "../../generated/search/loaders.ts";
import type {DocSet} from "../manifest.ts";
import {hitHref} from "../search/client.ts";
import {useDocsSearch} from "../search/useDocsSearch.ts";

// The search box of the documentation (p7 11.4). The index of this set and language is fetched at the first focus, as its own chunk, and
// nothing is asked of any server: the words never leave the browser. States: idle, loading, no result with tips, failed with Retry.
// A result opens the page at the heading that holds the words.

export function DocsSearch({set}: {set: DocSet}) {
  const t = useTranslations("docs");
  const locale = useLocale() as SearchLocale;
  const [query, setQuery] = useState("");
  const load = useCallback(() => {
    const loader = SEARCH_LOADERS[`${set}/${locale}`];
    return loader ? loader() : Promise.reject(new Error("no search index for this set and language"));
  }, [set, locale]);
  const {status, ensureLoaded, search} = useDocsSearch(locale, load);
  const hits = status === "ready" ? search(query) : [];
  const asked = query.trim() !== "";

  return (
    <div className="flex flex-col gap-2" data-docs-search>
      <SearchField aria-label={t("search.label")} value={query} onChange={setQuery} onFocus={ensureLoaded}>
        <SearchField.Group>
          <SearchField.SearchIcon>
            <Icon name="search" className="size-4" />
          </SearchField.SearchIcon>
          <SearchField.Input placeholder={t("search.placeholder")} />
          <SearchField.ClearButton />
        </SearchField.Group>
      </SearchField>
      <div aria-live="polite" className="text-muted text-xs">
        {asked && status === "loading" ? t("search.loading") : null}
        {asked && status === "ready" && hits.length > 0 ? t("search.results", {count: hits.length}) : null}
      </div>
      {asked && status === "error" ? (
        <div className="flex flex-wrap items-center gap-3 text-sm" role="alert">
          <span>{t("search.failed")}</span>
          <Button size="sm" variant="secondary" onPress={ensureLoaded}>
            {t("search.retry")}
          </Button>
        </div>
      ) : null}
      {asked && status === "ready" && hits.length === 0 ? (
        <div className="text-sm" data-docs-no-result>
          <p>{t("search.none", {query: query.trim()})}</p>
          <p className="text-muted text-xs">{t("search.tips")}</p>
        </div>
      ) : null}
      {hits.length > 0 ? (
        <ul className="bg-surface flex flex-col rounded-(--radius-box) p-1" data-docs-results>
          {hits.map((hit) => (
            <li key={hit.key}>
              <Link href={hitHref(set, hit)} className="hover:bg-default flex min-h-11 flex-col justify-center rounded-(--radius-box) px-3 py-1.5 text-sm">
                <span className="font-medium">{hit.heading}</span>
                {hit.anchor ? <span className="text-muted text-xs">{hit.title}</span> : null}
              </Link>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
