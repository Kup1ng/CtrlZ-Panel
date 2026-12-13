"use client";

import {useSearchParams} from "next/navigation";
import {useCallback, useEffect, useMemo, useState} from "react";

import {
  addChip,
  hrefWithState,
  parseUrlState,
  presetWindow,
  removeChip,
  scopeOf,
  urlParamsOf,
  type Chip,
  type RangeChoice,
  type RangeId,
  type Window,
} from "./statsModel.ts";

// What the person chose on the Statistics page: the range, the profile and the Refine chips (spec p5-analytics 8.5). It starts from the page's
// address and writes back to it with `replaceState`, so a reload or a shared link shows the same page and Back still leaves it (a chip is
// not a place). A domain chip is state only: a page URL never holds a domain (8.1). The parameters of a dialog (`ruleDialog`) are not ours
// and are left as they are.

const minuteOf = (ms: number): number => Math.floor(ms / 60_000) * 60;

export function useStatsView() {
  const params = useSearchParams();
  const [initial] = useState(() => parseUrlState(params));
  const [range, setRange] = useState<RangeChoice>(initial.range);
  const [custom, setCustom] = useState<Window | null>(initial.custom);
  const [profile, setProfileState] = useState<string | null>(initial.profile);
  const [chips, setChips] = useState<Chip[]>(initial.chips);
  // The end of a preset. It moves only when the person asks (a new range, Refresh), and it is whole minutes, so one view is one set of
  // cached answers and not a new request every render. Nothing renders it, so the server's clock and the browser's need not agree.
  const [anchor, setAnchor] = useState(() => minuteOf(Date.now()));

  const win: Window = useMemo(() => (range === "custom" && custom ? custom : presetWindow(range === "custom" ? "24h" : range, anchor)), [range, custom, anchor]);

  useEffect(() => {
    const next = hrefWithState(globalThis.location.href, urlParamsOf({range, custom, profile, chips}));
    if (next !== `${globalThis.location.pathname}${globalThis.location.search}${globalThis.location.hash}`) globalThis.history.replaceState(null, "", next);
  }, [range, custom, profile, chips]);

  const refresh = useCallback(() => setAnchor(minuteOf(Date.now())), []);
  const choosePreset = useCallback((id: RangeId) => {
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
    profile,
    chips,
    scope: scopeOf({window: win, profile, chips}),
    refresh,
    choosePreset,
    chooseCustom,
    setProfile: setProfileState,
    refine: useCallback((chip: Chip) => setChips((all) => addChip(all, chip)), []),
    unrefine: useCallback((kind: Chip["kind"]) => setChips((all) => removeChip(all, kind)), []),
    clear: useCallback(() => setChips([]), []),
    /** Gives a chip made from a link the name a list later showed for it. */
    name: useCallback((kind: Chip["kind"], value: string, label: string) => setChips((all) => all.map((c) => (c.kind === kind && c.value === value && !c.label ? {...c, label} : c))), []),
  };
}

export type StatsView = ReturnType<typeof useStatsView>;
