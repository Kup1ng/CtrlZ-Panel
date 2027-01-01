// What the Statistics kit (spec p5-analytics 8.5) draws, and the arithmetic behind it. No React here, so every rule is a plain test.

export const SERIES = ["blocked", "bypassed", "redirected"] as const;
export type SeriesKey = (typeof SERIES)[number];

/** One step of the chart: `t` is the start of the step in epoch milliseconds, the counts are whole queries. */
export type ChartPoint = {t: number} & Record<SeriesKey, number>;

export type ChartMode = "line" | "bars";
export const CHART_MODES: readonly ChartMode[] = ["line", "bars"];

export type KpiId = "all" | SeriesKey;
export const KPI_IDS: readonly KpiId[] = ["all", ...SERIES];

/** `previous` is null when the page has no figure for the period before (the first day of a tenant). `refused` belongs to All queries only. */
export type KpiTile = {id: KpiId; value: number; previous: number | null; refused?: number};

export type GeoRow = {code: string; count: number};

export type Change = {kind: "up" | "down" | "same" | "none"; fraction: number};

/** The change against the previous period. No baseline (null, or 0 with something now) is "none", not an infinite rise. */
export function changeOf(value: number, previous: number | null): Change {
  if (previous === null || (previous === 0 && value > 0)) return {kind: "none", fraction: 0};
  if (previous === 0) return {kind: "same", fraction: 0};
  const fraction = (value - previous) / previous;
  // A thousandth of a percent shows as 0% and is not a trend.
  if (Math.abs(fraction) < 0.0005) return {kind: "same", fraction: 0};
  return {kind: fraction > 0 ? "up" : "down", fraction: Math.abs(fraction)};
}

// ---- Zoom -----------------------------------------------------------------------------------------------------------------

/** A run of steps of the base data, both ends included. Zooming narrows the view to whole steps and never to a point between two. */
export type View = {from: number; to: number};

export const fullView = (length: number): View => ({from: 0, to: Math.max(0, length - 1)});

export const viewLength = (view: View): number => view.to - view.from + 1;

export const isFullView = (view: View, length: number): boolean => view.from === 0 && view.to === length - 1;

/** The step under a fraction (0 to 1) of the plot width. Bars sit in bands, so a bar owns its band; a line has points on the edges. */
export function stepAtFraction(fraction: number, length: number, mode: ChartMode): number {
  if (length <= 0) return 0;
  const f = Math.min(1, Math.max(0, Number.isFinite(fraction) ? fraction : 0));
  const index = mode === "bars" ? Math.floor(f * length) : Math.round(f * (length - 1));
  return Math.min(length - 1, Math.max(0, index));
}

/** Where the centre of a step is, as a fraction of the plot width. The inverse of `stepAtFraction`, for the handles and the shaded span. */
export function fractionOfStep(step: number, length: number, mode: ChartMode): number {
  if (length <= 1) return 0;
  return mode === "bars" ? (step + 0.5) / length : step / (length - 1);
}

/** The two handles of a pending span, in steps of the current view. `start` is always before `end`. */
export type Span = {start: number; end: number};

export const fullSpan = (length: number): Span => ({start: 0, end: Math.max(0, length - 1)});

/** A span from any two steps in any order, kept inside the view and at least two steps wide (one step has no span to zoom to). */
export function spanBetween(a: number, b: number, length: number): Span {
  const hi = Math.max(0, length - 1);
  let start = Math.min(Math.max(0, Math.min(a, b)), hi);
  let end = Math.min(Math.max(0, Math.max(a, b)), hi);
  if (end - start < 1) {
    if (end < hi) end = start + 1;
    else start = Math.max(0, end - 1);
  }
  return {start, end};
}

/** One handle moved by `delta` steps. It stops one step short of the other, so the span never closes up. */
export function moveHandle(span: Span, handle: "start" | "end", delta: number, length: number): Span {
  const hi = Math.max(0, length - 1);
  if (handle === "start") return {start: Math.min(Math.max(0, span.start + delta), Math.max(0, span.end - 1)), end: span.end};
  return {start: span.start, end: Math.max(Math.min(hi, span.end + delta), Math.min(hi, span.start + 1))};
}

/** One handle put on a given step, with the same stop. */
export function placeHandle(span: Span, handle: "start" | "end", step: number, length: number): Span {
  return moveHandle(span, handle, step - span[handle], length);
}

/** Is there something to zoom to: a span narrower than the whole view. */
export const canZoom = (span: Span, length: number): boolean => span.end - span.start + 1 < length;

/** The new view for a span of the current view, in steps of the base data. */
export function zoomView(view: View, span: Span): View {
  return {from: view.from + span.start, to: view.from + span.end};
}

/** The edges of a view in milliseconds: the start of its first step and the end of its last one. */
export function viewEdges(points: readonly ChartPoint[], view: View, stepMs: number): {from: number; to: number} | null {
  const first = points[view.from];
  const last = points[view.to];
  return first && last ? {from: first.t, to: last.t + stepMs} : null;
}

export const total = (point: ChartPoint): number => point.blocked + point.bypassed + point.redirected;

// ---- Colour of the map ----------------------------------------------------------------------------------------------------

/** 1 to 5, from the share of the largest count on a square-root scale, so one big country does not turn the rest the same pale tint. 0 for no data. */
export function mapLevel(count: number, max: number): 0 | 1 | 2 | 3 | 4 | 5 {
  if (!(count > 0) || !(max > 0)) return 0;
  const level = Math.ceil(Math.sqrt(Math.min(1, count / max)) * 5);
  return Math.min(5, Math.max(1, level)) as 1 | 2 | 3 | 4 | 5;
}
