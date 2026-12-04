"use client";

import type {Overview} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Card, Chip} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useEffect, useState} from "react";

import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {byteSize, DISK_LOOK, diskLevel, INGEST_LOOK, ingestLevel} from "./ingestParts.ts";

// P5 8.9: how the statistics pipeline is doing, for the admin. It is a fact about the machine (the hub's backlog, its newest stored row and
// the ClickHouse disk) and names no tenant, domain, address or count of one tenant. Status is a word and an icon, never colour alone.

/** A tick that re-judges the age of the hub's last report even when the Overview itself is not re-fetched, so a hub that went quiet shows. */
function useNow(everyMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), everyMs);
    return () => window.clearInterval(id);
  }, [everyMs]);
  return now;
}

export function IngestSection({ingest}: {ingest: Overview["ingest"]}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const now = useNow(15_000);

  return (
    <section aria-labelledby="overview-ingest" className="flex flex-col gap-2" data-testid="overview-ingest">
      <h2 id="overview-ingest" className="text-base font-medium">
        {t("overview.ingest.title")}
      </h2>
      {!ingest ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="ingest-empty">
          <SectionEmpty icon="info" title={t("overview.ingest.empty.title")} description={t("overview.ingest.empty.text")} size="md" className="py-8" />
        </div>
      ) : (
        <IngestCard ingest={ingest} now={now} format={format} />
      )}
    </section>
  );
}

function IngestCard({ingest, now, format}: {ingest: NonNullable<Overview["ingest"]>; now: number; format: ReturnType<typeof useAppFormat>}) {
  const t = useTranslations("nodes");
  const level = ingestLevel(ingest, now);
  const look = INGEST_LOOK[level];
  const backlog = byteSize(ingest.backlog_bytes);
  const disk = ingest.disk_free_pct === undefined ? undefined : diskLevel(ingest.disk_free_pct);

  return (
    <Card className="gap-4 p-4" data-ingest-level={level}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-0.5">
          {/* Only the level is announced, and only when it changes: the times below move on every report. */}
          <div role="status" aria-live="polite">
            <Chip size="sm" variant="soft" color={look.color} data-testid="ingest-chip">
              <Icon name={look.icon} className="size-3.5" />
              <Chip.Label>{t(`overview.ingest.level.${level}`)}</Chip.Label>
            </Chip>
          </div>
          <p className="text-muted text-xs">{t(`overview.ingest.levelText.${level}`)}</p>
        </div>
      </div>
      <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Stat id="backlog" label={t("overview.ingest.backlog")} hint={t("overview.ingest.backlogHint")}>
          <span className="tabular-nums">{t(`overview.ingest.size.${backlog.unit}`, {value: format.number(backlog.value, {maximumFractionDigits: 1})})}</span>
        </Stat>
        <Stat id="newest" label={t("overview.ingest.newest")} hint={t("overview.ingest.newestHint")}>
          {ingest.newest_ts ? (
            <time dateTime={ingest.newest_ts} title={format.dateTime(ingest.newest_ts)}>
              {format.relative(ingest.newest_ts, now)}
            </time>
          ) : (
            <span className="text-muted">{t("overview.ingest.noRow")}</span>
          )}
        </Stat>
        <Stat id="disk" label={t("overview.ingest.disk")} hint={t("overview.ingest.diskHint")}>
          {ingest.disk_free_pct === undefined || disk === undefined ? (
            <span className="text-muted">{t("notReported")}</span>
          ) : (
            <Chip size="sm" variant="soft" color={DISK_LOOK[disk].color} data-disk-level={disk}>
              <Icon name={DISK_LOOK[disk].icon} className="size-3.5" />
              <Chip.Label>{t("overview.ingest.diskFree", {pct: format.number(ingest.disk_free_pct / 100, {style: "percent", maximumFractionDigits: 0})})}</Chip.Label>
            </Chip>
          )}
        </Stat>
        <Stat id="reported" label={t("overview.ingest.reported")} hint={t("overview.ingest.reportedHint")}>
          <time dateTime={ingest.reported_at} title={format.dateTime(ingest.reported_at)}>
            {format.relative(ingest.reported_at, now)}
          </time>
        </Stat>
      </dl>
    </Card>
  );
}

function Stat({id, label, hint, children}: {id: string; label: string; hint: string; children: React.ReactNode}) {
  return (
    <div className="flex min-w-0 flex-col gap-1" data-testid={`ingest-${id}`}>
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="m-0 flex flex-col gap-0.5">
        <span className="text-sm font-medium">{children}</span>
        <span className="text-muted text-xs">{hint}</span>
      </dd>
    </div>
  );
}
