"use client";

import type MiniSearch from "minisearch";
import {useCallback, useRef, useState} from "react";
import type {SearchLocale} from "@ctrlz/i18n/normalize.ts";

import type {SearchDoc} from "./options.ts";
import {openIndex, searchHits, type Hit} from "./client.ts";

// The states of p7 11.4: idle (nothing asked for yet), loading, ready, and failed with a way to try again. The index is fetched at the
// first call of `ensureLoaded`, which the box makes when it is first focused, and not before: a page that nobody searches loads nothing.

export type SearchStatus = "idle" | "loading" | "ready" | "error";

export function useDocsSearch(locale: SearchLocale, load: () => Promise<{default: unknown}>) {
  const [status, setStatus] = useState<SearchStatus>("idle");
  const index = useRef<MiniSearch<SearchDoc> | null>(null);
  const pending = useRef(false);

  const ensureLoaded = useCallback(() => {
    if (index.current || pending.current) return;
    pending.current = true;
    setStatus("loading");
    load().then(
      (module) => {
        index.current = openIndex(module.default, locale);
        pending.current = false;
        setStatus("ready");
      },
      () => {
        pending.current = false;
        setStatus("error");
      },
    );
  }, [load, locale]);

  const search = useCallback((query: string): Hit[] => (index.current ? searchHits(index.current, query, locale) : []), [locale]);

  return {status, ensureLoaded, search};
}
