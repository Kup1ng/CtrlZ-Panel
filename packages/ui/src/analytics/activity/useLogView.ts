"use client";

import {NO_LOG_FILTERS, type LogFilterValues, type LogPageSize} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {useSearchParams} from "next/navigation";
import {useCallback, useEffect, useMemo, useState} from "react";

import {hrefWithState, type Window} from "../statsModel.ts";
import {
  logPresetWindow,
  logUrlParams,
  parseLogUrl,
  setFilter,
  toggleFilter,
  type FilterKind,
  type LogRangeChoice,
  type LogRangeId,
} from "./logModel.ts";

// What the person chose on the Activity Log page: the range, the filters, the page size and the search text (spec p5-analytics 8.7). It starts
// from the page's address and writes back to it with `replaceState`, so a reload or a shared link shows the same list and Back still leaves the
// page. The search text is state only, like the domain chip of Statistics: a page URL never holds a domain (8.1).

const minuteOf = (ms: number): number => Math.floor(ms / 60_000) * 60;

export function useLogView() {
  const params = useSearchParams();
  const [initial] = useState(() => parseLogUrl(params));
  const [range, setRange] = useState<LogRangeChoice>(initial.range);
  const [custom, setCustom] = useState<Window | null>(initial.custom);
  const [filters, setFilters] = useState<LogFilterValues>(initial.filters);
  const [limit, setLimitState] = useState<LogPageSize>(initial.limit);
  const [text, setText] = useState("");
  // The end of a preset: it moves only when the person asks (a new range, Reload), and it is whole minutes, so one view is one set of cached
  // answers and not a new request at every render.
  const [anchor, setAnchor] = useState(() => minuteOf(Date.now()));

  const realtime = range === "realtime";
  const win: Window | null = useMemo(() => {
    if (range === "realtime") return null;
    if (range === "custom" && custom) return custom;
    return logPresetWindow(range === "custom" ? "1h" : range, anchor);
  }, [range, custom, anchor]);

  useEffect(() => {
    const next = hrefWithState(globalThis.location.href, logUrlParams({range, custom, filters, limit}));
    if (next !== `${globalThis.location.pathname}${globalThis.location.search}${globalThis.location.hash}`) globalThis.history.replaceState(null, "", next);
  }, [range, custom, filters, limit]);

  const reload = useCallback(() => setAnchor(minuteOf(Date.now())), []);
  const choosePreset = useCallback((id: LogRangeId) => {
    setRange(id);
    setCustom(null);
    setAnchor(minuteOf(Date.now()));
  }, []);
  const chooseCustom = useCallback((w: Window) => {
    setRange("custom");
    setCustom(w);
  }, []);

  return {
    range,
    custom,
    window: win,
    realtime,
    filters,
    limit,
    text,
    reload,
    choosePreset,
    chooseCustom,
    setText,
    setLimit: useCallback((size: LogPageSize) => setLimitState(size), []),
    toggle: useCallback((kind: FilterKind, value: string | number, on: boolean) => setFilters((f) => toggleFilter(f, kind, value, on)), []),
    setKind: useCallback((kind: FilterKind, values: readonly (string | number)[]) => setFilters((f) => setFilter(f, kind, values)), []),
    clearFilters: useCallback(() => setFilters(NO_LOG_FILTERS), []),
  };
}

export type LogViewState = ReturnType<typeof useLogView>;
