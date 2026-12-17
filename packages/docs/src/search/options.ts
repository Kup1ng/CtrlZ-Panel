import type {Options} from "minisearch";
import {normalize, type SearchLocale} from "@ctrlz/i18n/normalize.ts";

// The options of the documentation index (p7 11.4). A MiniSearch index does not store its tokenizer, so the builder and the box in the
// browser both take them from here: a word is cut and folded the same way when it is stored and when it is asked for (R59).

/** One section of one page. The id is `<page>#<anchor>`; an empty anchor is the top of the page. */
export type SearchDoc = {id: string; pageId: string; anchor: string; title: string; heading: string; text: string};

/** The index of a set and a language is refused above this size, gzip-compressed (p7 11.4, D31). */
export const MAX_COMPRESSED_BYTES = 300 * 1024;

export function indexOptions(locale: SearchLocale): Options<SearchDoc> {
  return {
    fields: ["title", "heading", "text"],
    storeFields: ["pageId", "anchor", "title", "heading"],
    idField: "id",
    // The whole text is folded first and then cut, because a zero-width joiner becomes a space in the folding and would otherwise stay
    // inside a term.
    tokenize: (text) => normalize(text, locale).split(/[\s\p{P}\p{S}]+/u).filter(Boolean),
    searchOptions: {prefix: true, fuzzy: 0.2, boost: {title: 3, heading: 2}, combineWith: "AND"},
  };
}
