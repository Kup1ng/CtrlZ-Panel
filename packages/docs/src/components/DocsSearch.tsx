"use client";

import {Link} from "@ctrlz/i18n/navigation.ts";
import type {SearchLocale} from "@ctrlz/i18n/normalize.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, SearchField} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";
import {useCallback, useEffect, useId, useRef, useState} from "react";

import {SEARCH_LOADERS} from "../../generated/search/loaders.ts";
import type {DocSet} from "../manifest.ts";
import {hitHref} from "../search/client.ts";
import {useDocsSearch} from "../search/useDocsSearch.ts";

// The search box of the documentation (p7 11.4). The index of this set and language is fetched at the first focus, as its own chunk, and
// nothing is asked of any server: the words never leave the browser. States: idle, loading, no result with tips, failed with Retry.
// A result opens the page at the heading that holds the words.
//
// Keyboard and screen reader as the jump palette of the shell (11.4). The palette is react-aria's autocomplete: focus stays in the search box,
// ArrowDown and ArrowUp move a virtual focus over the items, the active one is named by aria-activedescendant, Enter opens it, and Escape clears
// the box. The input and the keys match the palette: the box keeps the focus, the first hit is active as soon as there are hits (so Enter alone
// opens the best one, as it does in the palette), and the keys are vertical, so they mean the same in rtl. The results differ on purpose: the
// palette's items are menu items (HeroUI Pro Command), and these are a listbox of options, because this list is always on the page and is no menu.
// The input role is the palette's and was kept on purpose: the palette's input is a searchbox (shell.spec.ts finds it by that role), and
// aria-activedescendant, aria-controls and aria-autocomplete are all supported on a searchbox. A combobox would promise a popup with an expanded
// state, and this list is always on the page, so the box stays a searchbox.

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
  const listId = useId();
  const optionRefs = useRef<(HTMLAnchorElement | null)[]>([]);
  const [active, setActive] = useState(0);
  // A new query starts at the best hit again, and a list that got shorter never leaves the active one past its end.
  const current = hits.length === 0 ? -1 : Math.min(active, hits.length - 1);
  const optionId = (i: number) => `${listId}-option-${i}`;

  useEffect(() => {
    if (current >= 0) optionRefs.current[current]?.scrollIntoView?.({block: "nearest"});
  }, [current]);

  const onKeyDown = (event: {key: string; preventDefault: () => void}) => {
    if (hits.length === 0) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActive(Math.min(current + 1, hits.length - 1));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActive(Math.max(current - 1, 0));
    } else if (event.key === "Enter") {
      // The same click a pointer makes, so the link goes through the router with its locale and its heading anchor.
      event.preventDefault();
      optionRefs.current[current]?.click();
    }
  };

  return (
    <div className="flex flex-col gap-2" data-docs-search>
      <SearchField
        aria-label={t("search.label")}
        value={query}
        onChange={(value) => {
          setQuery(value);
          setActive(0);
        }}
        onFocus={ensureLoaded}
        onKeyDown={onKeyDown}
      >
        <SearchField.Group>
          <SearchField.SearchIcon>
            <Icon name="search" className="size-4" />
          </SearchField.SearchIcon>
          <SearchField.Input
            placeholder={t("search.placeholder")}
            aria-autocomplete="list"
            aria-controls={hits.length > 0 ? listId : undefined}
            aria-activedescendant={current >= 0 ? optionId(current) : undefined}
          />
          <SearchField.ClearButton />
        </SearchField.Group>
      </SearchField>
      <div aria-live="polite" className="text-muted text-xs">
        {asked && status === "loading" ? t("search.loading") : null}
        {asked && status === "ready" && hits.length > 0 ? t("search.results", {count: hits.length}) : null}
      </div>
      {asked ? null : (
        <p className="text-muted text-xs" data-docs-idle>
          {t("search.idle")}
        </p>
      )}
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
        <div id={listId} role="listbox" aria-label={t("search.label")} className="bg-surface flex flex-col rounded-(--radius-box) p-1" data-docs-results>
          {hits.map((hit, i) => (
            <Link
              key={hit.key}
              ref={(el: HTMLAnchorElement | null) => {
                optionRefs.current[i] = el;
              }}
              id={optionId(i)}
              role="option"
              aria-selected={i === current}
              tabIndex={-1}
              data-active={i === current ? "true" : undefined}
              href={hitHref(set, hit)}
              className="hover:bg-default data-[active=true]:bg-default flex min-h-11 flex-col justify-center rounded-(--radius-box) px-3 py-1.5 text-sm"
            >
              <span className="font-medium">{hit.heading}</span>
              {hit.anchor ? <span className="text-muted text-xs">{hit.title}</span> : null}
            </Link>
          ))}
        </div>
      ) : null}
    </div>
  );
}
