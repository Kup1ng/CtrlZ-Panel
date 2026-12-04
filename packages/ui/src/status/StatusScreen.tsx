"use client";

// /status (spec p3 10, Plan T-125): a page of the panel itself, reached from the logo menu. P3 renders what it can truthfully measure, which is whether
// this panel answers (api-client hooks/status.ts: a public probe every 30 seconds while a person is there, and a button that asks now). The health
// of the DNS pair belongs to P4, which adds its row when it has something measured to say; until then there is no row for it, because a row
// that always says "not reported" tells a person nothing and looks like a fault. The analytics row is P5 8.9: the state the hub wrote for its
// ingest (ok, delayed or unavailable) and the time of the newest row it stored, from `GET /analytics/status`, which is Postgres alone and so
// answers while ClickHouse does not. It names no tenant and no count. Status is always an icon and a word, never colour alone.

import {useAnalyticsStatus} from "@ctrlz/api-client/hooks/analytics.ts";
import {usePanelProbe} from "@ctrlz/api-client/hooks/status.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import type {GeneralIconName} from "@ctrlz/icons/hugeicons.ts";
import {Button, Card, Chip, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";

import {SectionError} from "../feedback/SectionError.tsx";
import {PageHeader} from "../shell/PageHeader.tsx";
import {analyticsLevel, type Level} from "./statusParts.ts";

const LEVEL: Record<Level, {color: "success" | "warning" | "danger" | "default"; icon: GeneralIconName}> = {
  ok: {color: "success", icon: "check"},
  degraded: {color: "warning", icon: "warning"},
  down: {color: "danger", icon: "error"},
  unknown: {color: "default", icon: "info"},
};

export function StatusScreen() {
  const t = useTranslations("api");
  const f = useAppFormat();
  const probe = usePanelProbe();
  const data = probe.data;
  const analytics = useAnalyticsStatus();
  // TanStack keeps the last good `data` when a later refetch fails, so the data alone would go on saying "Working" after the route has
  // stopped answering. A failed last read is "not reported", and the old answer and its time are not shown beside it.
  const analyticsData = analytics.isError ? undefined : analytics.data;
  const analyticsState = analyticsData ? analyticsLevel(analyticsData.state) : "unknown";
  const level: Level = !data ? "unknown" : !data.reachable ? "down" : data.degraded ? "degraded" : "ok";

  return (
    <div data-screen="status">
      <PageHeader icon="shield" title={t("statusPage.title")} subtitle={t("statusPage.subtitle")} helpKey="status" />
      <div className="flex w-full max-w-3xl flex-col gap-4 pb-8">
        <Card className="gap-4 p-4" data-testid="status-summary">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-3">
              <span aria-hidden="true" className="tile-11 bg-default text-foreground grid size-11 shrink-0 place-items-center text-xl">
                <Icon name={LEVEL[level].icon} className="size-5" />
              </span>
              <div className="flex min-w-0 flex-col gap-0.5">
                {/* Only the level is announced, and only when it changes: the time below changes on every probe (every 30 s), and a reader would speak it over whatever the person is reading (S8-r2-3). */}
                <div role="status" aria-live="polite">
                  <h2 className="text-base font-semibold">{t(`statusPage.summary.${level}`)}</h2>
                </div>
                <p className="text-muted text-xs">
                  {data ? t("statusPage.checked", {when: f.dateTime(data.at)}) : t("statusPage.checking")}
                </p>
              </div>
            </div>
            <Button variant="secondary" isPending={probe.isFetching || analytics.isFetching} onPress={() => void Promise.all([probe.refetch(), analytics.refetch()])}>
              {t("statusPage.checkNow")}
            </Button>
          </div>
        </Card>

        {/* A failed probe is an answer (the "down" level), so this is only a probe that was cancelled or broke in our own code. */}
        {probe.isError && !data ? <SectionError error={probe.error} onRetry={() => void probe.refetch()} /> : null}

        <ul aria-label={t("statusPage.list")} className="flex flex-col gap-2">
          <Row
            id="panel"
            name={t("statusPage.rows.panel.name")}
            text={t("statusPage.rows.panel.text")}
            level={level}
            detail={data?.reachable ? t("statusPage.rows.panel.ms", {ms: f.number(data.ms)}) : undefined}
            loading={probe.isPending}
          />
          <Row
            id="analytics"
            name={t("statusPage.rows.analytics.name")}
            text={t(`statusPage.rows.analytics.text.${analyticsState}`)}
            level={analyticsState}
            label={t(`statusPage.rows.analytics.level.${analyticsState}`)}
            detail={analyticsData?.newest_ts ? t("statusPage.rows.analytics.newest", {when: f.dateTime(analyticsData.newest_ts * 1000)}) : undefined}
            loading={analytics.isPending}
          />
        </ul>
        <p className="text-muted text-xs" data-testid="status-scope">
          {t("statusPage.scope")}
        </p>
        <p className="text-muted text-xs">{t("statusPage.note")}</p>
      </div>
    </div>
  );
}

function Row({id, name, text, level, label, detail, loading = false}: {id: string; name: string; text: string; level: Level; label?: string; detail?: string; loading?: boolean}) {
  const t = useTranslations("api");
  const chip = LEVEL[level];
  return (
    <li data-status-row={id} data-level={level} className="bg-surface flex flex-wrap items-center gap-x-4 gap-y-2 rounded-(--radius-box) px-4 py-3">
      <div className="flex min-w-0 flex-1 basis-56 flex-col gap-0.5">
        <span className="text-sm font-medium">{name}</span>
        <span className="text-muted text-xs">{text}</span>
      </div>
      {detail ? <span className="text-muted text-xs tabular-nums">{detail}</span> : null}
      {loading ? (
        <Skeleton aria-hidden className="h-6 w-20 rounded-full" />
      ) : (
        <Chip size="sm" color={chip.color} variant="soft" data-testid="status-chip">
          <Icon name={chip.icon} className="size-3.5" />
          {label ?? t(`statusPage.level.${level}`)}
        </Chip>
      )}
    </li>
  );
}
