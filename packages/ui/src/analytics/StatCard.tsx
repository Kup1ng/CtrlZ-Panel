"use client";

import type {AnalyticsCoverage} from "@ctrlz/api-client/hooks/analytics.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Card, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {SectionEmpty} from "../feedback/SectionEmpty.tsx";
import {SectionError} from "../feedback/SectionError.tsx";

// The frame every widget of the Statistics page sits in (spec p5-analytics 8.5: "each widget has its own query, loads alone and fails alone"),
// and the states it shows: skeletons while it loads, the empty state, the maintenance line when analytics is away (T-126), the too-heavy line,
// and for any other failure its own Retry. A widget that fails never takes its neighbours with it.

/** The words of the Partial Data badge (T-284): the reasons the API names, written out. Nothing when the answer is whole. */
export function PartialBadge({coverage}: {coverage: AnalyticsCoverage | undefined}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  if (!coverage || coverage.reasons.length === 0) return null;
  const reasons = format.list(coverage.reasons.map((r) => t(`stats.coverage.${r}`)));
  return (
    <p className="text-warning-soft-foreground bg-warning-soft flex items-start gap-1.5 rounded-(--radius) px-2 py-1 text-xs" data-testid="partial-data" role="status">
      <Icon name="warning" className="mt-0.5 size-3.5 shrink-0" />
      <span>{t("partial", {reasons})}</span>
    </p>
  );
}

export function StatCard({title, actions, coverage, note, children, testId, className}: {title: ReactNode; actions?: ReactNode; coverage?: AnalyticsCoverage; note?: ReactNode; children: ReactNode; testId?: string; className?: string}) {
  return (
    <Card className={["min-w-0 gap-3 p-4", className ?? ""].filter(Boolean).join(" ")} data-testid={testId}>
      <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-medium">{title}</h2>
        {actions}
      </Card.Header>
      <Card.Content className="flex min-w-0 flex-col gap-3">
        <PartialBadge coverage={coverage} />
        {note}
        {children}
      </Card.Content>
    </Card>
  );
}

export type QueryLike<T> = {data: T | undefined; isPending: boolean; isError: boolean; error: unknown; isPlaceholderData: boolean; refetch: () => unknown};

export function QueryBody<T>({query, isEmpty, empty, rows = 4, children}: {query: QueryLike<T>; isEmpty?: (data: T) => boolean; empty?: ReactNode; rows?: number; children: (data: T) => ReactNode}) {
  const t = useTranslations("analytics");
  if (query.isPending) {
    return (
      <div aria-busy="true" aria-label={t("stats.state.loading")} className="flex flex-col gap-2" role="status">
        {Array.from({length: rows}, (_, i) => (
          <Skeleton key={i} aria-hidden className="h-8 w-full rounded-(--radius)" />
        ))}
      </div>
    );
  }
  if (query.isError || query.data === undefined) {
    if (hasCode(query.error, "analytics_unavailable")) return <p className="text-muted text-sm" data-testid="widget-maintenance" role="status">{t("maintenance")}</p>;
    if (hasCode(query.error, "analytics_too_heavy")) return <p className="text-muted text-sm" data-testid="widget-too-heavy" role="status">{t("too_heavy")}</p>;
    return <SectionError error={query.error} text={t("stats.state.failed")} onRetry={() => void query.refetch()} />;
  }
  if (isEmpty?.(query.data)) return <SectionEmpty size="sm" title={empty ?? t("stats.list.empty")} />;
  // While another range or tab loads the old answer stays, a little dimmer, so the card does not jump to skeletons at each choice.
  return (
    <div aria-busy={query.isPlaceholderData} className={query.isPlaceholderData ? "opacity-60 transition-opacity motion-reduce:transition-none" : "transition-opacity motion-reduce:transition-none"}>
      {children(query.data)}
    </div>
  );
}
