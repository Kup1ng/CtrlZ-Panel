"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button, Card, Skeleton} from "@heroui/react";
import {ChartTooltip, Segment} from "@heroui-pro/react";
import {BarChart} from "@heroui-pro/react/bar-chart";
import {LineChart} from "@heroui-pro/react/line-chart";
import {useTranslations} from "next-intl";
import {useId, useRef, useState, type KeyboardEvent, type PointerEvent} from "react";
import {useLocale} from "react-aria-components";

import {useDirectionalKeys} from "../hooks/useDirectionalKeys.ts";
import {
  canZoom,
  CHART_MODES,
  fractionOfStep,
  fullSpan,
  fullView,
  isFullView,
  moveHandle,
  placeHandle,
  SERIES,
  spanBetween,
  stepAtFraction,
  total,
  viewEdges,
  viewLength,
  zoomView,
  type ChartMode,
  type ChartPoint,
  type SeriesKey,
  type Span,
  type View,
} from "./model.ts";
import {useChartMode} from "./useChartMode.ts";

// The chart of the Statistics page (spec p5-analytics 8.5): Blocked, Bypassed and Redirected as a line or as bars, kept per browser.
//
// Time runs left to right in both languages, so the plot, the zoom rail and the keys that move its handles sit in `dir="ltr"`, while the
// numbers and dates are written by the app's format (Persian digits and the Jalali calendar in fa). Zoom works on whole steps:
//   - a drag over the plot picks a span and zooms to it when the pointer is released;
//   - two handles on a rail under the plot do the same from the keyboard: Tab to a handle, move it with the arrow keys, press Enter;
//   - "Reset zoom" returns to the whole range, and a table under a disclosure holds the same numbers for a reader of text.

const Y_AXIS_WIDTH = 44;
const PLOT_MARGIN = {top: 8, right: 8, bottom: 0, left: 0} as const;
/** The plot area is the wrapper minus the Y axis on its start side and the margin on its end side: the zoom rail and the shade use the same box. */
const PLOT_INSET = Y_AXIS_WIDTH + PLOT_MARGIN.right;
const DAY_MS = 86_400_000;
const TABLE_MAX_ROWS = 2000;

// Colours come from the semantic tokens. Colour alone is not enough (red and green look alike to some readers), so each line also has its own
// dash, and the legend, tooltip and table name every series in words.
const COLOR: Record<SeriesKey, string> = {blocked: "var(--danger)", bypassed: "var(--success)", redirected: "var(--accent)"};
const DASH: Record<SeriesKey, string | undefined> = {blocked: undefined, bypassed: "7 4", redirected: "2 4"};

export type ZoomEdges = {from: number; to: number};

export type StatsChartProps = {
  /**
   * The steps of the range, oldest first. The zoom starts again when this is another series: a different step length, first step, last step or
   * number of steps. A new array with the same content (built inline on each render) keeps the zoom, so the page need not memoise it.
   */
  points: readonly ChartPoint[] | undefined;
  /** The length of one step in milliseconds, as the server answered it. */
  stepMs: number;
  isLoading?: boolean;
  /** Tells the page the zoomed span (milliseconds, step edges), or `null` after Reset zoom, so it can fetch a finer step. The chart zooms on its own data either way. */
  onZoom?: (edges: ZoomEdges | null) => void;
  height?: number;
};

function Swatch({series, mode}: {series: SeriesKey; mode: ChartMode}) {
  return (
    <svg aria-hidden className="h-3 w-6 shrink-0" focusable="false" viewBox="0 0 24 12">
      {mode === "bars" ? (
        <rect fill={COLOR[series]} height="10" rx="2" width="14" x="5" y="1" />
      ) : (
        <line stroke={COLOR[series]} strokeDasharray={DASH[series]} strokeLinecap="round" strokeWidth="2.5" x1="1" x2="23" y1="6" y2="6" />
      )}
    </svg>
  );
}

export function StatsChart({points, stepMs, isLoading = false, onZoom, height = 240}: StatsChartProps) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const {isNext, isPrev} = useDirectionalKeys();
  const {direction} = useLocale();
  const [mode, setMode] = useChartMode();
  const hintId = useId();
  const plotRef = useRef<HTMLDivElement>(null);
  const railRef = useRef<HTMLDivElement>(null);
  const anchor = useRef<number | null>(null);
  const dragged = useRef(false);
  const name = (key: SeriesKey): string => (key === "blocked" ? t("series.blocked") : key === "bypassed" ? t("series.bypassed") : t("series.redirected"));

  const all = points ?? [];
  // New data (another range, a refetch at a finer step) starts at its whole span: the view and the pending span belong to the data they were made on.
  // "New" is judged by the shape of the series, not by the identity of the array, so a parent that rebuilds the same array on every render (as it does
  // when a zoom changes its own state) does not undo the zoom.
  const shape = points === undefined ? "" : `${points.length}:${points[0]?.t ?? ""}:${points[points.length - 1]?.t ?? ""}:${stepMs}`;
  const [seen, setSeen] = useState(shape);
  const [view, setView] = useState<View>(() => fullView(all.length));
  const [span, setSpan] = useState<Span>(() => fullSpan(all.length));
  const [tableOpen, setTableOpen] = useState(false);
  if (seen !== shape) {
    setSeen(shape);
    setView(fullView(all.length));
    setSpan(fullSpan(all.length));
    // React runs this render again at once with the new state. The rest of this pass would index the new data with the old span.
    return null;
  }

  const visible = all.slice(view.from, view.to + 1);
  const n = visible.length;
  const zoomed = !isFullView(view, all.length);
  const spanMs = n > 0 ? visible[n - 1]!.t - visible[0]!.t + stepMs : 0;
  const hasData = visible.some((p) => total(p) > 0);

  // Direction of time on the page: the rail is left to right, so "later" is the key that points right, which is the end key in English and the start key in Persian.
  const later = (e: KeyboardEvent) => (direction === "rtl" ? isPrev(e) : isNext(e));
  const earlier = (e: KeyboardEvent) => (direction === "rtl" ? isNext(e) : isPrev(e));

  const applySpan = (next: Span) => {
    if (!canZoom(next, n)) return;
    const nextView = zoomView(view, next);
    setView(nextView);
    setSpan(fullSpan(viewLength(nextView)));
    const edges = viewEdges(all, nextView, stepMs);
    if (edges) onZoom?.(edges);
  };

  const reset = () => {
    setView(fullView(all.length));
    setSpan(fullSpan(all.length));
    onZoom?.(null);
  };

  const fractionAt = (clientX: number, el: HTMLElement | null): number | null => {
    if (!el) return null;
    const rect = el.getBoundingClientRect();
    const width = rect.width - PLOT_INSET;
    if (!(width > 0)) return null;
    return (clientX - rect.left - Y_AXIS_WIDTH) / width;
  };

  // ---- drag over the plot ----
  const onPlotDown = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || n < 2) return;
    const f = fractionAt(e.clientX, plotRef.current);
    // A press on the Y axis or outside the plot is not the start of a span.
    if (f === null || f < 0 || f > 1) return;
    anchor.current = stepAtFraction(f, n, mode);
    dragged.current = false;
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };
  const onPlotMove = (e: PointerEvent<HTMLDivElement>) => {
    if (anchor.current === null) return;
    const f = fractionAt(e.clientX, plotRef.current);
    if (f === null) return;
    const step = stepAtFraction(f, n, mode);
    if (step !== anchor.current) dragged.current = true;
    if (dragged.current) setSpan(spanBetween(anchor.current, step, n));
  };
  const onPlotUp = (e: PointerEvent<HTMLDivElement>) => {
    if (anchor.current === null) return;
    const from = anchor.current;
    anchor.current = null;
    e.currentTarget.releasePointerCapture?.(e.pointerId);
    if (!dragged.current) return;
    const f = fractionAt(e.clientX, plotRef.current);
    const step = f === null ? from : stepAtFraction(f, n, mode);
    applySpan(spanBetween(from, step, n));
    dragged.current = false;
  };
  const onPlotCancel = () => {
    anchor.current = null;
    dragged.current = false;
    setSpan(fullSpan(n));
  };

  // ---- the handles of the rail ----
  const onHandleKey = (handle: "start" | "end") => (e: KeyboardEvent<HTMLDivElement>) => {
    const page = Math.max(1, Math.round(n / 10));
    let next: Span | null = null;
    if (later(e)) next = moveHandle(span, handle, 1, n);
    else if (earlier(e)) next = moveHandle(span, handle, -1, n);
    else if (e.key === "PageUp") next = moveHandle(span, handle, page, n);
    else if (e.key === "PageDown") next = moveHandle(span, handle, -page, n);
    else if (e.key === "Home") next = placeHandle(span, handle, 0, n);
    else if (e.key === "End") next = placeHandle(span, handle, n - 1, n);
    else if (e.key === "Enter") {
      e.preventDefault();
      applySpan(span);
      return;
    } else if (e.key === "Escape") next = fullSpan(n);
    if (!next) return;
    e.preventDefault();
    setSpan(next);
  };
  const onHandleDown = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture?.(e.pointerId);
    e.currentTarget.dataset.dragging = "true";
    e.currentTarget.focus();
  };
  const onHandleMove = (handle: "start" | "end") => (e: PointerEvent<HTMLDivElement>) => {
    if (e.currentTarget.dataset.dragging !== "true") return;
    const f = fractionAt(e.clientX, railRef.current);
    if (f === null) return;
    setSpan((current) => placeHandle(current, handle, stepAtFraction(f, n, mode), n));
  };
  const onHandleUp = (e: PointerEvent<HTMLDivElement>) => {
    delete e.currentTarget.dataset.dragging;
    e.currentTarget.releasePointerCapture?.(e.pointerId);
  };

  // The plot is left to right, and a Persian date inside it would be reordered by the bidi algorithm ("10 Azar 1405" shown as "Azar 1405 10"). An isolate
  // in the page's own direction keeps each label whole; English needs none.
  // Written as code points: an escape in the source gets turned into the raw invisible character by some tools.
  const RLI = String.fromCodePoint(0x2067);
  const PDI = String.fromCodePoint(0x2069);
  const whole = (text: string) => (direction === "rtl" ? RLI + text + PDI : text);
  const byDay = stepMs < DAY_MS && spanMs > DAY_MS * 1.5;
  const tick = (value: number | string) => whole(byDay ? format.date(Number(value)) : stepMs >= DAY_MS ? format.date(Number(value)) : format.time(Number(value)));
  const yTick = (value: number) => format.number(value);
  // Hourly steps over several days would repeat one date on every tick, so the ticks are the first step of each day, thinned to about ten.
  const dayTicks = (() => {
    if (!byDay) return undefined;
    const firsts = visible.filter((p, i) => i === 0 || format.date(p.t) !== format.date(visible[i - 1]!.t)).map((p) => p.t);
    const every = Math.max(1, Math.ceil(firsts.length / 10));
    return firsts.filter((_, i) => i % every === 0);
  })();

  const data = visible.map((p) => ({t: p.t, blocked: p.blocked, bypassed: p.bypassed, redirected: p.redirected}));

  const tooltip = ({active, label, payload}: {active?: boolean; label?: unknown; payload?: readonly {dataKey?: unknown; color?: string; stroke?: string; name?: unknown; value?: unknown}[]}) => {
    if (!active || !payload?.length) return null;
    return (
      <ChartTooltip>
        <ChartTooltip.Header dir={direction}>{format.dateTime(Number(label))}</ChartTooltip.Header>
        {payload.map((entry) => (
          <ChartTooltip.Item key={String(entry.dataKey)}>
            <ChartTooltip.Indicator color={entry.color ?? entry.stroke} />
            <ChartTooltip.Label>{String(entry.name)}</ChartTooltip.Label>
            <ChartTooltip.Value>{format.number(Number(entry.value))}</ChartTooltip.Value>
          </ChartTooltip.Item>
        ))}
      </ChartTooltip>
    );
  };

  const shadeStart = mode === "bars" ? span.start / Math.max(1, n) : fractionOfStep(span.start, n, mode);
  const shadeEnd = mode === "bars" ? (span.end + 1) / Math.max(1, n) : fractionOfStep(span.end, n, mode);
  const pending = canZoom(span, n);

  const control = (
    <Segment aria-label={t("chart.type.label")} selectedKey={mode} onSelectionChange={(key) => setMode(String(key) === "bars" ? "bars" : "line")} size="sm">
      {CHART_MODES.map((m) => (
        <Segment.Item key={m} id={m}>
          {m === "line" ? t("chart.type.line") : t("chart.type.bars")}
        </Segment.Item>
      ))}
    </Segment>
  );

  if (isLoading || points === undefined) {
    return (
      <Card aria-busy="true" data-testid="stats-chart">
        <Card.Header className="flex-row items-center justify-between gap-3">
          <Card.Title className="text-base">{t("chart.title")}</Card.Title>
        </Card.Header>
        <Card.Content>
          <Skeleton aria-hidden className="w-full rounded-(--radius-box)" style={{height}} />
        </Card.Content>
      </Card>
    );
  }

  return (
    <Card data-mode={mode} data-testid="stats-chart">
      <Card.Header className="flex-row flex-wrap items-center justify-between gap-3">
        <Card.Title className="text-base">{t("chart.title")}</Card.Title>
        {control}
      </Card.Header>
      <Card.Content className="flex flex-col gap-3">
        <ul aria-label={t("chart.legend")} className="flex flex-wrap items-center gap-x-4 gap-y-1">
          {SERIES.map((key) => (
            <li key={key} className="text-muted flex items-center gap-1.5 text-xs">
              <Swatch mode={mode} series={key} />
              {name(key)}
            </li>
          ))}
        </ul>

        {n === 0 || !hasData ? (
          <>
            <p className="text-muted py-10 text-center text-sm" data-testid="stats-chart-empty">
              {t("chart.empty")}
            </p>
            {/* A zoomed span can be all zero while the whole range is not: the way back must stay. */}
            {zoomed ? (
              <Button className="self-start" onPress={reset} size="sm" variant="tertiary">
                {t("chart.zoom.reset")}
              </Button>
            ) : null}
          </>
        ) : (
          <>
            {/* Time runs left to right in both languages. The wrapper also takes the drag: the chart keeps its own pointer events for the tooltip. */}
            <div
              ref={plotRef}
              className="relative touch-pan-y select-none"
              data-mode={mode}
              data-testid="stats-plot"
              dir="ltr"
              onPointerCancel={onPlotCancel}
              onPointerDown={onPlotDown}
              onPointerMove={onPlotMove}
              onPointerUp={onPlotUp}
              role="group"
              aria-label={t("chart.title")}
            >
              {mode === "line" ? (
                <LineChart data={data} height={height} margin={PLOT_MARGIN}>
                  <LineChart.Grid vertical={false} />
                  <LineChart.XAxis dataKey="t" minTickGap={32} ticks={dayTicks} tickFormatter={tick} tickMargin={8} />
                  <LineChart.YAxis allowDecimals={false} tickFormatter={yTick} width={Y_AXIS_WIDTH} />
                  {SERIES.map((key) => (
                    <LineChart.Line
                      key={key}
                      dataKey={key}
                      dot={false}
                      isAnimationActive={false}
                      name={name(key)}
                      stroke={COLOR[key]}
                      strokeDasharray={DASH[key]}
                      strokeWidth={2}
                      type="linear"
                    />
                  ))}
                  <LineChart.Tooltip content={tooltip} />
                </LineChart>
              ) : (
                <BarChart data={data} height={height} margin={PLOT_MARGIN}>
                  <BarChart.Grid vertical={false} />
                  <BarChart.XAxis dataKey="t" minTickGap={32} ticks={dayTicks} tickFormatter={tick} tickMargin={8} />
                  <BarChart.YAxis allowDecimals={false} tickFormatter={yTick} width={Y_AXIS_WIDTH} />
                  {SERIES.map((key) => (
                    <BarChart.Bar key={key} dataKey={key} fill={COLOR[key]} isAnimationActive={false} maxBarSize={14} name={name(key)} radius={[3, 3, 0, 0]} />
                  ))}
                  <BarChart.Tooltip content={tooltip} />
                </BarChart>
              )}
              {pending ? (
                <div
                  aria-hidden
                  className="bg-accent/15 border-accent pointer-events-none absolute top-2 border-x"
                  data-testid="stats-shade"
                  style={{
                    insetInlineStart: `calc(${Y_AXIS_WIDTH}px + (100% - ${PLOT_INSET}px) * ${shadeStart})`,
                    width: `calc((100% - ${PLOT_INSET}px) * ${shadeEnd - shadeStart})`,
                    height: height - 8 - 28,
                  }}
                />
              ) : null}
            </div>

            {n > 1 ? (
              <div className="flex flex-col gap-2" data-testid="stats-zoom" role="group" aria-label={t("chart.zoom.label")} aria-describedby={hintId}>
                {/* The rail is the same width as the plot area, so a handle sits under the step it stands for. */}
                <div ref={railRef} className="relative h-6" dir="ltr" data-testid="stats-rail">
                  <div className="bg-default absolute inset-y-0 my-auto h-1 rounded-full" style={{insetInlineStart: Y_AXIS_WIDTH, insetInlineEnd: PLOT_MARGIN.right}} />
                  <div className="pointer-events-none absolute inset-y-0" style={{insetInlineStart: Y_AXIS_WIDTH, insetInlineEnd: PLOT_MARGIN.right}}>
                    {/* The part of the rail between the handles, the same span the plot shades. */}
                    <div aria-hidden className="bg-accent/40 absolute inset-y-0 my-auto h-1 rounded-full" style={{insetInlineStart: `${fractionOfStep(span.start, n, mode) * 100}%`, width: `${(fractionOfStep(span.end, n, mode) - fractionOfStep(span.start, n, mode)) * 100}%`}} />
                    {(["start", "end"] as const).map((handle) => {
                      const step = span[handle];
                      const f = fractionOfStep(step, n, mode);
                      return (
                        <div
                          key={handle}
                          aria-label={handle === "start" ? t("chart.zoom.start") : t("chart.zoom.end")}
                          aria-orientation="horizontal"
                          aria-valuemax={n - 1}
                          aria-valuemin={0}
                          aria-valuenow={step}
                          aria-valuetext={format.dateTime(visible[step]!.t)}
                          className="bg-accent border-surface pointer-events-auto absolute top-1/2 size-4 -translate-x-1/2 -translate-y-1/2 cursor-ew-resize touch-none rounded-full border-2 outline-none focus-visible:ring-2 focus-visible:ring-[var(--focus)] focus-visible:ring-offset-2"
                          data-handle={handle}
                          onKeyDown={onHandleKey(handle)}
                          onPointerDown={onHandleDown}
                          onPointerMove={onHandleMove(handle)}
                          onPointerUp={onHandleUp}
                          role="slider"
                          style={{insetInlineStart: `${f * 100}%`}}
                          tabIndex={0}
                        />
                      );
                    })}
                  </div>
                </div>
                <p className="text-muted text-xs" id={hintId}>
                  {t("chart.zoom.hint")}
                </p>
                <div className="flex flex-wrap items-center gap-2">
                  <Button isDisabled={!pending} onPress={() => applySpan(span)} size="sm" variant="secondary">
                    {t("chart.zoom.apply")}
                  </Button>
                  {zoomed ? (
                    <Button onPress={reset} size="sm" variant="tertiary">
                      {t("chart.zoom.reset")}
                    </Button>
                  ) : null}
                  {zoomed ? (
                    <span className="text-muted text-xs" data-testid="stats-range">
                      {t("chart.zoom.range", {from: format.dateTime(visible[0]!.t), to: format.dateTime(visible[n - 1]!.t + stepMs)})}
                    </span>
                  ) : null}
                </div>
              </div>
            ) : zoomed ? (
              <Button className="self-start" onPress={reset} size="sm" variant="tertiary">
                {t("chart.zoom.reset")}
              </Button>
            ) : null}
          </>
        )}

        <details className="group" data-testid="stats-table-disclosure" onToggle={(e) => setTableOpen(e.currentTarget.open)}>
          <summary className="text-accent-soft-foreground focus-visible:ring-focus cursor-pointer rounded-(--radius) py-1 text-sm outline-none focus-visible:ring-2">{t("chart.table.show")}</summary>
          {tableOpen ? (
            // A scrolling area must take focus, or a keyboard cannot reach the rows below the fold (axe: scrollable-region-focusable).
            // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
            <div className="mt-2 max-h-80 overflow-auto" role="region" aria-label={t("chart.table.caption")} tabIndex={0}>
              <table className="w-full text-sm tabular-nums">
                <caption className="sr-only">{t("chart.table.caption")}</caption>
                <thead>
                  <tr className="text-muted text-start">
                    <th className="py-1 pe-3 text-start font-medium" scope="col">
                      {t("chart.table.time")}
                    </th>
                    {SERIES.map((key) => (
                      <th key={key} className="py-1 pe-3 text-end font-medium" scope="col">
                        {name(key)}
                      </th>
                    ))}
                    <th className="py-1 text-end font-medium" scope="col">
                      {t("chart.table.total")}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {visible.slice(0, TABLE_MAX_ROWS).map((p) => (
                    <tr key={p.t} className="border-border border-t">
                      <th className="py-1 pe-3 text-start font-normal" scope="row">
                        {format.dateTime(p.t)}
                      </th>
                      {SERIES.map((key) => (
                        <td key={key} className="py-1 pe-3 text-end">
                          {format.number(p[key])}
                        </td>
                      ))}
                      <td className="py-1 text-end">{format.number(total(p))}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {visible.length > TABLE_MAX_ROWS ? <p className="text-muted py-2 text-xs">{t("chart.table.truncated", {count: TABLE_MAX_ROWS})}</p> : null}
            </div>
          ) : null}
        </details>
      </Card.Content>
    </Card>
  );
}

