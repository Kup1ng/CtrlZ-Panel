"use client";

import {useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode, type RefObject} from "react";

import {drawnIndexes, offsetsOf, windowRange, windowRangeOf, type Window as RowWindow} from "./virtualWindow.ts";

// A long list of rows of one height, drawn by window (FE 8.10, spec p2 10.6: the rules list of 10,000 rows). A `ListBox` in a `Virtualizer`
// is the right tool for a list of options, but its items are options and may not hold a switch, a check box and four buttons; a row of the
// Rules list does, so this places rows by their index itself and draws only the window. It is a plain `role="list"` of `role="listitem"`
// rows, each with its place in the whole list (`aria-posinset`, `aria-setsize`), so a screen reader hears "12 of 9,880". The size of the whole list
// is `setSize` (the loaded rows are only `count`): the caller gives the total it knows, or -1 while more pages may come and it does not know it, the
// value ARIA has for an unknown size.
//
// The scroll area is the list's own, with a height the caller gives, and it is focusable through the controls it holds. The row with the
// keyboard focus is always drawn, so Tab does not lose its place when the list scrolls under it. `onWindow` tells the screen which rows
// are drawn, to ask for the next page of the cursor.
//
// `scroll="page"` (FE-17) is the same list with no scroll area of its own: it is as tall as its rows and the page's nearest scrolling ancestor
// (the main column of the shell, or the window) moves it, so there is one scroll on the screen and not a box inside a page that also scrolls.
// The window is then worked out from where the list's top is in that ancestor. A toolbar above it can stay in view with `sticky`.

/** `count` is the rows that are loaded (the window works on it); `setSize` is the size of the whole list for a screen reader, -1 when unknown. */
export type RowPlace = {style: CSSProperties; index: number; count: number; setSize: number};

export type VirtualRowsProps = {
  label: string;
  count: number;
  /** The size of the whole list when it is more than the loaded rows, or -1 when it is not known yet. Defaults to `count`. */
  setSize?: number;
  /** Distance from the top of one row to the top of the next, in px. The row itself is drawn a little shorter, which is the gap. */
  pitch: number;
  /**
   * The slot of one row, when rows are not all the height of `pitch` (a group header is smaller than a row). The caller keeps it stable
   * (`useCallback`): the places of all rows are worked out again when it changes. Without it every row has `pitch`.
   */
  pitchOf?: (index: number) => number;
  /** Classes for the scroll area: its height and its look. */
  className?: string;
  renderRow: (index: number, place: RowPlace) => ReactNode;
  onWindow?: (window: RowWindow) => void;
  /** Rows kept on each side of the visible ones. */
  overscan?: number;
  /** Shown under the last row (a loading line while the next page comes). */
  footer?: ReactNode;
  /** Names the list that is shown (a search, a filter, a sort). When it changes the area goes back to the first row: another list has no use for the offset of the old one. */
  resetKey?: string;
  /**
   * The stable key of the row at an index. A list whose rows can move while pages arrive (grouped by what has been loaded so far) gives it,
   * and the row with the keyboard focus is then followed by its key and not by its place, so the focus stays on the same item. The row
   * element carries the same key in `data-key`.
   */
  keyOf?: (index: number) => string;
  /** `own` (default): a scroll area of its own with the height in `className`. `page`: no scroll area, the page scrolls and `className` has no height. */
  scroll?: "own" | "page";
  /** With `scroll="page"`: the sticky bar above the list, so that bringing the list back to the top leaves its first row under the bar and not behind it. */
  stickyTop?: RefObject<HTMLElement | null>;
};

/** The nearest ancestor that scrolls vertically, or the window when the page itself does. */
function scrollerOf(el: HTMLElement): HTMLElement | Window {
  for (let p = el.parentElement; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
    const overflow = getComputedStyle(p).overflowY;
    if (overflow === "auto" || overflow === "scroll" || overflow === "overlay") return p;
  }
  return window;
}

// Before the browser has measured the area (the server render, the first paint) the window assumes this many pixels.
const FIRST_VIEWPORT = 640;

export function VirtualRows({label, count, setSize = count, pitch, pitchOf, className, renderRow, onWindow, overscan = 3, footer, resetKey, keyOf, scroll = "own", stickyTop}: VirtualRowsProps) {
  const area = useRef<HTMLDivElement>(null);
  const listEl = useRef<HTMLDivElement>(null);
  const pageMode = scroll === "page";
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(FIRST_VIEWPORT);
  const [focusedAt, setFocusedAt] = useState<number | null>(null);
  const [focusedKey, setFocusedKey] = useState<string | null>(null);
  const frame = useRef<number | null>(null);

  // The page scrolls: the window is where the top of the list is in the scrolling ancestor, and how tall that ancestor is. It is measured again
  // when it scrolls or is resized, and when the rows change, since a list that grows or shrinks above it moves it without a scroll.
  const measurePage = useCallback(() => {
    const el = listEl.current;
    if (!el) return;
    const scroller = scrollerOf(el);
    const edge = scroller instanceof Window ? 0 : scroller.getBoundingClientRect().top;
    const height = scroller instanceof Window ? window.innerHeight : scroller.clientHeight;
    setScrollTop(Math.max(0, edge - el.getBoundingClientRect().top));
    setViewport(height || FIRST_VIEWPORT);
  }, []);
  useLayoutEffect(() => {
    if (!pageMode) return;
    const el = listEl.current;
    if (!el) return;
    measurePage();
    const scroller = scrollerOf(el);
    const onMove = () => {
      if (frame.current !== null) return;
      frame.current = requestAnimationFrame(() => {
        frame.current = null;
        measurePage();
      });
    };
    // A window and an element both listen, but TypeScript cannot call the overloads of a union of the two, so the listener goes through EventTarget.
    const target: EventTarget = scroller;
    target.addEventListener("scroll", onMove, {passive: true});
    window.addEventListener("resize", onMove);
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(onMove);
    if (observer && !(scroller instanceof Window)) observer.observe(scroller);
    return () => {
      target.removeEventListener("scroll", onMove);
      window.removeEventListener("resize", onMove);
      observer?.disconnect();
    };
  }, [pageMode, measurePage, count]);

  useLayoutEffect(() => {
    if (pageMode) return;
    const el = area.current;
    if (!el) return;
    setViewport(el.clientHeight || FIRST_VIEWPORT);
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => setViewport(el.clientHeight || FIRST_VIEWPORT));
    observer.observe(el);
    return () => observer.disconnect();
  }, [pageMode]);

  // The same scroll area serves every list (so a row under the pointer or the keyboard keeps its place while a list loads), and so the
  // offset is put back by hand: without it a shorter list would show the clamped end of the offset of the last one.
  const syncScrollTop = useCallback(() => setScrollTop(area.current?.scrollTop ?? 0), []);
  const lastReset = useRef(resetKey);
  useLayoutEffect(() => {
    if (lastReset.current === resetKey) return;
    lastReset.current = resetKey;
    if (pageMode) {
      // The page keeps its place, unless the top of the list has gone above the edge: then the list is brought back to it.
      const el = listEl.current;
      if (el) {
        const scroller = scrollerOf(el);
        const edge = scroller instanceof Window ? 0 : scroller.getBoundingClientRect().top;
        const above = el.getBoundingClientRect().top - edge;
        const bar = stickyTop?.current?.offsetHeight ?? 0;
        // Same reason: a window and an element both scroll by, and the one-signature shape below is what both fit.
        const scrollable: {scrollBy: (options: ScrollToOptions) => void} = scroller;
        if (above < bar) scrollable.scrollBy({top: above - bar});
      }
      measurePage();
      return;
    }
    if (area.current) area.current.scrollTop = 0;
    // The state is read back from the area in this same layout pass, so the first paint of the new list is not drawn from the old offset.
    syncScrollTop();
  }, [resetKey, pageMode, measurePage, stickyTop, syncScrollTop]);

  useEffect(
    () => () => {
      if (frame.current !== null) cancelAnimationFrame(frame.current);
    },
    [],
  );

  const onScroll = useCallback(() => {
    if (frame.current !== null) return;
    frame.current = requestAnimationFrame(() => {
      frame.current = null;
      syncScrollTop();
    });
  }, [syncScrollTop]);

  const offsets = useMemo(() => (pitchOf ? offsetsOf(count, pitchOf) : null), [pitchOf, count]);
  const range = useMemo(
    () => (offsets ? windowRangeOf({scrollTop, viewport, offsets, overscan}) : windowRange({scrollTop, viewport, pitch, count, overscan})),
    [offsets, scrollTop, viewport, pitch, count, overscan],
  );
  const focused = useMemo(() => {
    if (!keyOf) return focusedAt;
    if (focusedKey === null) return null;
    for (let i = 0; i < count; i++) if (keyOf(i) === focusedKey) return i;
    return null;
  }, [keyOf, focusedKey, focusedAt, count]);
  const indexes = useMemo(() => drawnIndexes(range, focused, count), [range, focused, count]);

  const reported = useRef<RowWindow | null>(null);
  useEffect(() => {
    if (reported.current?.start === range.start && reported.current.end === range.end) return;
    reported.current = range;
    onWindow?.(range);
  }, [range, onWindow]);

  return (
    <div
      ref={area}
      onScroll={pageMode ? undefined : onScroll}
      className={["virtual-rows", pageMode ? "" : "overflow-y-auto overscroll-contain", className ?? ""].filter(Boolean).join(" ")}
    >
      <div
        ref={listEl}
        role="list"
        aria-label={label}
        className="@container relative"
        style={{height: offsets ? offsets[count] : count * pitch}}
        onFocusCapture={(event) => {
          const row = (event.target as HTMLElement).closest<HTMLElement>("[data-index]");
          const index = row ? Number(row.dataset.index) : NaN;
          setFocusedAt(Number.isNaN(index) ? null : index);
          setFocusedKey(row?.dataset.key ?? null);
        }}
        onBlurCapture={(event) => {
          if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
            setFocusedAt(null);
            setFocusedKey(null);
          }
        }}
      >
        {indexes.map((index) => renderRow(index, {index, count, setSize, style: {position: "absolute", insetInline: 0, top: offsets ? offsets[index]! : index * pitch}}))}
      </div>
      {footer}
    </div>
  );
}
