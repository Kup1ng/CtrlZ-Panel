"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Skeleton} from "@heroui/react";
import {KPI} from "@heroui-pro/react/kpi";
import {useTranslations} from "next-intl";

import {changeOf, KPI_IDS, type KpiId, type KpiTile} from "./model.ts";

// The four KPI tiles of the Statistics page (spec p5-analytics 8.5): All queries, Blocked, Bypassed and Redirected, each with the change
// against the previous period, and a second line "n refused" on All queries when that is above 0.
//
// Markup. KPI.Title is a `dt` and KPI.Value a `dd`, and both sit two divs deep inside the card, so a `dl` around the cards never contains
// them as axe wants (it fails `dlitem` and `definition-list`; checked on axe-core 4.14.0). The wrapper is therefore a list, the title carries
// role="term" (which `dlitem` skips, as the Overview page does) and the value is our own element with role="definition", not KPI.Value:
// the figure has to come from the app's number format (Persian digits), which KPI.Value would redo with its own.

/** The widths the four tiles take: two by two on a phone, in one row from the xl breakpoint of the page's own container. */
const GRID = "grid grid-cols-2 gap-3 xl:grid-cols-4";

export function KpiRow({tiles, isLoading = false}: {tiles?: readonly KpiTile[]; isLoading?: boolean}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();

  if (isLoading || !tiles) {
    return (
      <ul aria-busy="true" aria-label={t("kpi.label")} className={GRID} data-testid="stats-kpis">
        {KPI_IDS.map((id) => (
          <li key={id}>
            <Skeleton aria-hidden className="h-28 w-full rounded-(--radius-box)" />
          </li>
        ))}
      </ul>
    );
  }

  const title = (id: KpiId) => {
    switch (id) {
      case "all":
        return t("kpi.all");
      case "blocked":
        return t("series.blocked");
      case "bypassed":
        return t("series.bypassed");
      case "redirected":
        return t("series.redirected");
    }
  };

  return (
    <ul aria-label={t("kpi.label")} className={GRID} data-testid="stats-kpis">
      {tiles.map((tile) => {
        const change = changeOf(tile.value, tile.previous);
        const percent = format.number(change.fraction, {style: "percent", maximumFractionDigits: 1});
        const said =
          change.kind === "up"
            ? t("kpi.change.up", {percent})
            : change.kind === "down"
              ? t("kpi.change.down", {percent})
              : change.kind === "same"
                ? t("kpi.change.same")
                : t("kpi.change.none");
        return (
          <li key={tile.id} data-testid={`kpi-${tile.id}`}>
            <KPI>
              <KPI.Header>
                <KPI.Title role="term">{title(tile.id)}</KPI.Title>
              </KPI.Header>
              <KPI.Content>
                <div className="flex min-w-0 flex-col gap-1">
                  <span role="definition" className="kpi__value tabular-nums" data-testid={`kpi-${tile.id}-value`}>
                    {format.number(tile.value)}
                  </span>
                  {tile.id === "all" && tile.refused !== undefined && tile.refused > 0 ? (
                    <span className="text-muted text-xs tabular-nums" data-testid="kpi-refused">
                      {t("kpi.refused", {count: tile.refused})}
                    </span>
                  ) : null}
                </div>
                {/* The chip is the picture of the change; the sentence is for a reader that cannot see it. With no earlier period there is no chip,
                    and the sentence is shown, so a missing figure is not read as no change. */}
                {tile.previous === null ? (
                  <span className="text-muted text-xs" data-testid="kpi-incomplete">
                    {t("kpi.change.incomplete")}
                  </span>
                ) : (
                  <span className="sr-only">{said}</span>
                )}
                {change.kind === "none" ? null : (
                  <KPI.Trend aria-hidden trend={change.kind === "up" ? "up" : change.kind === "down" ? "down" : "neutral"}>
                    {percent}
                  </KPI.Trend>
                )}
              </KPI.Content>
            </KPI>
          </li>
        );
      })}
    </ul>
  );
}
