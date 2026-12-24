"use client";

import type {PreviewPoint} from "@ctrlz/api-client/hooks/preview.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {ChartTooltip} from "@heroui-pro/react";
import {BarChart} from "@heroui-pro/react/bar-chart";
import {useTranslations} from "next-intl";
import {useLocale} from "react-aria-components";

import {chartPoints} from "./previewModel.ts";

// The queries of the changed names in each half hour (spec p5-analytics 9.2 step 5, T-152). One series, so there is no legend: the title and the
// accessible name say what it is. Time runs left to right in both languages, so the plot sits in `dir="ltr"` while the numbers and dates are
// written by the app's format (Jalali and Persian digits in fa). A Persian date inside the plot would be reordered by the bidi algorithm, so each
// label is isolated in the page's own direction, as the statistics chart does.

const HEIGHT = 180;
const Y_AXIS_WIDTH = 44;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

export function PreviewChart({series}: {series: readonly PreviewPoint[]}) {
  const t = useTranslations("profiles");
  const format = useAppFormat();
  const {direction} = useLocale();
  const data = chartPoints(series);
  const empty = !data.some((p) => p.queries > 0);
  if (empty) {
    return (
      <p className="text-muted py-6 text-center text-sm" data-testid="preview-chart-empty">
        {t("filters.preview.chart.empty")}
      </p>
    );
  }
  const RLI = String.fromCodePoint(0x2067);
  const PDI = String.fromCodePoint(0x2069);
  const whole = (text: string) => (direction === "rtl" ? RLI + text + PDI : text);
  const spanMs = data[data.length - 1]!.t - data[0]!.t + HOUR_MS / 2;
  const byDay = spanMs > DAY_MS * 1.5;
  const tick = (value: number | string) => whole(byDay ? format.date(Number(value)) : format.time(Number(value)));
  // Half-hour steps over several days would repeat one date on every tick, so the ticks are the first step of each day, thinned to about six.
  const dayTicks = (() => {
    if (!byDay) return undefined;
    const firsts = data.filter((p, i) => i === 0 || format.date(p.t) !== format.date(data[i - 1]!.t)).map((p) => p.t);
    const every = Math.max(1, Math.ceil(firsts.length / 6));
    return firsts.filter((_, i) => i % every === 0);
  })();

  const tooltip = ({active, label, payload}: {active?: boolean; label?: unknown; payload?: readonly {value?: unknown; color?: string; fill?: string}[]}) => {
    if (!active || !payload?.length) return null;
    const entry = payload[0]!;
    return (
      <ChartTooltip>
        <ChartTooltip.Header dir={direction}>{format.dateTime(Number(label))}</ChartTooltip.Header>
        <ChartTooltip.Item>
          <ChartTooltip.Indicator color={entry.color ?? entry.fill} />
          <ChartTooltip.Label>{t("filters.preview.chart.queries")}</ChartTooltip.Label>
          <ChartTooltip.Value>{format.number(Number(entry.value))}</ChartTooltip.Value>
        </ChartTooltip.Item>
      </ChartTooltip>
    );
  };

  return (
    <div dir="ltr" role="group" aria-label={t("filters.preview.chart.label")} data-testid="preview-chart">
      <BarChart data={data} height={HEIGHT} margin={{top: 8, right: 8, bottom: 0, left: 0}}>
        <BarChart.Grid vertical={false} />
        <BarChart.XAxis dataKey="t" minTickGap={48} ticks={dayTicks} tickFormatter={tick} tickMargin={8} />
        <BarChart.YAxis allowDecimals={false} tickFormatter={(v: number) => format.number(v)} width={Y_AXIS_WIDTH} />
        <BarChart.Bar dataKey="queries" fill="var(--accent)" isAnimationActive={false} maxBarSize={10} name={t("filters.preview.chart.queries")} radius={[3, 3, 0, 0]} />
        <BarChart.Tooltip content={tooltip} />
      </BarChart>
    </div>
  );
}
