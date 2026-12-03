"use client";

import {useCallback, useSyncExternalStore} from "react";

import type {ChartMode} from "./model.ts";

// Line or Bars, kept in this browser (spec p5-analytics 8.5). A per-viewer convenience, as the Rules list size is: the value is "line" or "bars",
// storage is read in try/catch because it can be empty or refused (a private window), and a choice made while it is refused still holds for the
// rest of the visit, in memory. The server and the first client render are "line"; `useSyncExternalStore` re-renders when the saved value differs.

const KEY = "ctrlz.analytics.chart";
const listeners = new Set<() => void>();
let memory: ChartMode | null = null;

export function readChartMode(): ChartMode | null {
  try {
    const value = localStorage.getItem(KEY);
    return value === "line" || value === "bars" ? value : null;
  } catch {
    return null;
  }
}

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  window.addEventListener("storage", listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", listener);
  };
};
const snapshot = (): ChartMode => memory ?? readChartMode() ?? "line";
const serverSnapshot = (): ChartMode => "line";

export function useChartMode(): [ChartMode, (mode: ChartMode) => void] {
  const mode = useSyncExternalStore(subscribe, snapshot, serverSnapshot);
  const set = useCallback((next: ChartMode) => {
    memory = next;
    try {
      localStorage.setItem(KEY, next);
    } catch {
      // The choice is for this visit only.
    }
    for (const listener of listeners) listener();
  }, []);
  return [mode, set];
}

/** For a test: forget the in-memory choice. */
export function resetChartModeMemory(): void {
  memory = null;
}
