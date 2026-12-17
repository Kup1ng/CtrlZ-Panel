import type {SearchDoc} from "./options.ts";

// The search entries of the API reference (p7 11.5): one for each operation, one for the token section and one for the error table, in the index of the
// guide, so a person who types a word of an explanation, a path or an error code lands on /docs/api at the right place. The page id `api` is not a page of the
// manifest (the manifest ids are `[a-z0-9-]+` and a test keeps `api` out of them), and `hitHref` sends it to /docs/api#<anchor>.
//
// What an entry holds is what the page shows in that language: in Persian the Persian text of the operation, in English the description of the document. The
// summary, the method, the path and the id are in both, since a person searches for `POST /endpoints` in either language.

export const API_PAGE_ID = "api";

export type ApiOperationSource = {id: string; method: string; path: string; summary: string; description?: string};

export type ApiSearchSource = {
  operations: readonly ApiOperationSource[];
  /** The Persian text of each operation, by id; empty for English. */
  texts: Readonly<Record<string, string>>;
  /** The title of the page and the words of the two sections, from the `api` messages of the language. */
  title: string;
  tokens: {title: string; text: string};
  errors: {title: string; text: string};
};

/** The words of a description without its Markdown: code marks and the line breaks inside a paragraph. */
const plain = (text: string) => text.replace(/`/g, "").replace(/\s+/g, " ").trim();

export function apiDocuments(source: ApiSearchSource): SearchDoc[] {
  const docs: SearchDoc[] = [
    {id: `${API_PAGE_ID}#tokens`, pageId: API_PAGE_ID, anchor: "tokens", title: source.title, heading: source.tokens.title, text: plain(source.tokens.text)},
    {id: `${API_PAGE_ID}#errors`, pageId: API_PAGE_ID, anchor: "errors", title: source.title, heading: source.errors.title, text: plain(source.errors.text)},
  ];
  for (const op of source.operations) {
    const words = source.texts[op.id] ?? op.description ?? "";
    docs.push({
      id: `${API_PAGE_ID}#${op.id}`,
      pageId: API_PAGE_ID,
      anchor: op.id,
      title: source.title,
      heading: `${op.method} ${op.path}`,
      text: plain(`${op.id} ${op.summary} ${words}`),
    });
  }
  return docs;
}
