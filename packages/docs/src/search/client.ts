import MiniSearch, {type AsPlainObject} from "minisearch";
import {normalize, type SearchLocale} from "@ctrlz/i18n/normalize.ts";

import {API_PAGE_ID} from "./api.ts";
import {indexOptions, type SearchDoc} from "./options.ts";

// The browser side of the search (p7 11.4): open the finished index and ask it. Nothing here builds an index.

export type Hit = {key: string; pageId: string; anchor: string; title: string; heading: string};

export function openIndex(json: unknown, locale: SearchLocale): MiniSearch<SearchDoc> {
  return MiniSearch.loadJS(json as AsPlainObject, indexOptions(locale));
}

/** The best sections for a query, at most `limit`, one per place a person can land. An empty or all-mark query gives none. */
export function searchHits(index: MiniSearch<SearchDoc>, query: string, locale: SearchLocale, limit = 20): Hit[] {
  const folded = normalize(query, locale).trim();
  if (!folded) return [];
  return index.search(folded).slice(0, limit).map((r) => ({
    key: String(r.id),
    pageId: String(r.pageId),
    anchor: String(r.anchor),
    title: String(r.title),
    heading: String(r.heading),
  }));
}

/** The address of a hit inside its set, without the locale. */
export const hitHref = (set: string, hit: Pick<Hit, "pageId" | "anchor">): string =>
  // The API reference is one page of the panel, not a page of the manifest: its entries (an operation, the tokens, the errors) open it at their anchor.
  hit.pageId === API_PAGE_ID ? `/docs/api#${hit.anchor}` : `/docs/${set}/${hit.pageId}${hit.anchor ? `#${hit.anchor}` : ""}`;
