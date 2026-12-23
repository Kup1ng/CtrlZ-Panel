import {gzipSync} from "node:zlib";

import MiniSearch from "minisearch";
import type {SearchLocale} from "@ctrlz/i18n/normalize.ts";

import type {ManifestPage} from "../manifest.ts";
import {sectionsOf} from "../source.ts";
import {indexOptions, MAX_COMPRESSED_BYTES, type SearchDoc} from "./options.ts";

// Build side of the search (p7 11.4). Runs in Node at build time, never in the browser: the browser takes the finished JSON.

export type SourcePage = {page: ManifestPage; source: string};

/** The words of a platform's wizard file, for a page that shows it with `<SetupSteps>`. Empty when the file or version is unknown. */
export type ExpandSetup = (platform: string, version: string | null) => string;

/** One document per section of each page. */
export function documentsOf(pages: readonly SourcePage[], expandSetup?: ExpandSetup): SearchDoc[] {
  const docs: SearchDoc[] = [];
  for (const {page, source} of pages) {
    const sections = sectionsOf(source, expandSetup);
    const title = sections[0]?.heading ?? page.id;
    for (const section of sections) {
      // A section with no words of its own (a heading straight above another) is not a place to land.
      if (!section.text && section.anchor) continue;
      docs.push({id: `${page.id}#${section.anchor}`, pageId: page.id, anchor: section.anchor, title, heading: section.heading, text: section.text});
    }
  }
  return docs;
}

// No parameter properties: Node strips types only from syntax that has no runtime meaning, and scripts/index.mjs imports this file.
export class IndexTooLargeError extends Error {
  bytes: number;
  constructor(indexName: string, bytes: number) {
    super(`the search index ${indexName} is ${bytes} bytes compressed, over the ${MAX_COMPRESSED_BYTES} of the limit (p7 11.4): shorten the pages or split the set`);
    this.name = "IndexTooLargeError";
    this.bytes = bytes;
  }
}

/** The serialised index and its size. Throws `IndexTooLargeError` above the limit, so a build never ships a slow search. */
export function buildIndex(name: string, docs: readonly SearchDoc[], locale: SearchLocale): {json: string; compressed: number} {
  const index = new MiniSearch<SearchDoc>(indexOptions(locale));
  index.addAll([...docs]);
  const json = JSON.stringify(index);
  const compressed = gzipSync(json).length;
  if (compressed > MAX_COMPRESSED_BYTES) throw new IndexTooLargeError(name, compressed);
  return {json, compressed};
}
