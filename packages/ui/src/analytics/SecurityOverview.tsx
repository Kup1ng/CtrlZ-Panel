"use client";

import type {AnalyticsSummary} from "@ctrlz/api-client/hooks/analytics.ts";
import {useMe} from "@ctrlz/api-client/hooks/me.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {PartialBadge, QueryBody, StatCard} from "./StatCard.tsx";
import {protocolRows} from "./adapt.ts";
import type {QueryLike} from "./StatCard.tsx";

// The Security Overview card (spec p5-analytics 8.5): the share of encrypted DNS with its six protocols, Benign Blocks, and Home Country Traffic,
// with a link to Home Countries when the tenant has set none. It reads the same Summary as the KPIs, so it costs no request of its own.

function Section({title, children, testId}: {title: string; children: ReactNode; testId: string}) {
  return (
    <section aria-label={title} className="flex min-w-0 flex-1 basis-60 flex-col gap-2" data-testid={testId}>
      <h3 className="text-muted text-sm">{title}</h3>
      {children}
    </section>
  );
}

export function SecurityOverview({query, fullOnly}: {query: QueryLike<AnalyticsSummary>; fullOnly?: boolean}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  const me = useMe();
  const noHome = me.data?.tenant.home_countries.length === 0;
  const percent = (fraction: number) => format.number(fraction, {style: "percent", maximumFractionDigits: 1});

  return (
    <StatCard title={t("stats.security.title")} testId="stats-security">
      <QueryBody query={query} rows={2}>
        {(summary) => {
          const rows = protocolRows(summary);
          const counted = rows.some((r) => r.queries > 0);
          return (
            <div className="flex flex-col gap-3">
              <PartialBadge coverage={summary.coverage} />
              <div className="flex flex-wrap gap-x-8 gap-y-5">
              <Section title={t("stats.security.encrypted.title")} testId="security-encrypted">
                {counted ? (
                  <>
                    <p className="text-2xl tabular-nums">{percent(summary.encrypted.share)}</p>
                    <p className="text-muted text-xs">{t("stats.security.encrypted.text", {share: percent(summary.encrypted.share)})}</p>
                    <ul className="flex flex-col gap-1" aria-label={t("stats.security.encrypted.title")}>
                      {rows.map((r) => (
                        <li key={r.protocol} className="flex items-center gap-2 text-xs" data-protocol={r.protocol}>
                          <span className="w-12 shrink-0">{t(`stats.security.protocol.${r.protocol}`)}</span>
                          <span aria-hidden className="bg-default h-1.5 flex-1 overflow-hidden rounded-full">
                            <span className={`${r.encrypted ? "bg-accent" : "bg-muted"} block h-full rounded-full`} style={{width: `${Math.max(r.queries > 0 ? 2 : 0, r.share * 100)}%`}} />
                          </span>
                          <span className="text-muted w-14 shrink-0 text-end tabular-nums">{format.number(r.queries)}</span>
                        </li>
                      ))}
                    </ul>
                  </>
                ) : (
                  <p className="text-muted text-sm">{t("stats.security.encrypted.empty")}</p>
                )}
              </Section>
              <Section title={t("stats.security.benign.title")} testId="security-benign">
                {summary.current.blocked > 0 ? (
                  <>
                    <p className="text-2xl tabular-nums">{percent(summary.benign_blocks.share)}</p>
                    <p className="text-muted text-xs">{t("stats.security.benign.text", {share: percent(summary.benign_blocks.share), count: format.number(summary.benign_blocks.count)})}</p>
                  </>
                ) : (
                  <p className="text-muted text-sm">{t("stats.security.benign.empty")}</p>
                )}
              </Section>
              <Section title={t("stats.security.home.title")} testId="security-home">
                {noHome ? (
                  <>
                    <p className="text-muted text-sm">{t("stats.security.home.none")}</p>
                    <Link className="text-accent-soft-foreground self-start text-sm underline" href="/preferences/account" data-testid="home-countries-link">
                      {t("stats.security.home.set")}
                    </Link>
                  </>
                ) : fullOnly ? (
                  // Home Country Traffic reads the geography table, written at Full only (3.6): a figure of 0% would read as clean traffic.
                  <p className="text-muted text-sm" data-testid="home-full-only">
                    {t("full_only")}
                  </p>
                ) : summary.current.queries > 0 ? (
                  <>
                    <p className="text-2xl tabular-nums">{percent(summary.home_country.share)}</p>
                    <p className="text-muted text-xs">{t("stats.security.home.text", {share: percent(summary.home_country.share)})}</p>
                    <PartialBadge coverage={summary.home_country.coverage} />
                  </>
                ) : (
                  <p className="text-muted text-sm">{t("stats.security.home.empty")}</p>
                )}
              </Section>
              </div>
            </div>
          );
        }}
      </QueryBody>
    </StatCard>
  );
}

