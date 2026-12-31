"use client";

// /analytics/statistics (spec p5-analytics 8.5, WF "Analytics", T-275 to T-284, T-489): the four KPIs, the Security Overview, the chart with the
// Endpoints (or Clients) column beside it, Traffic Categories, the Blocked, Bypassed and Redirected cards, and Geography. Every widget has its own
// query, loads alone and fails alone; Refine adds chips that every widget follows. The answers of the routes become the kit's shapes in
// `adapt.ts` and nowhere else.

import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAnalyticsSeries, useAnalyticsStatus, useAnalyticsSummary, type AnalyticsTop} from "@ctrlz/api-client/hooks/analytics.ts";
import {catalogFiltersQueryOptions} from "@ctrlz/api-client/hooks/filters.ts";
import {useProfiles} from "@ctrlz/api-client/hooks/profiles.ts";
import {catalogServicesQueryOptions} from "@ctrlz/api-client/hooks/services.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Alert, Button} from "@heroui/react";
import {useQuery} from "@tanstack/react-query";
import {useLocale, useTranslations} from "next-intl";
import {useCallback, useEffect, useState} from "react";

import {useAllEndpoints} from "../endpoints/useAllEndpoints.ts";
import {SectionError} from "../feedback/SectionError.tsx";
import {PageHeader} from "../shell/PageHeader.tsx";
import {useUrlDialog} from "../dialog/useUrlDialog.ts";
import {ruleDialogValue} from "../dialog/dialogValues.ts";
import {catalogName} from "../profiles/filtersModel.ts";
import {MiniSelect} from "../profiles/rules/MiniSelect.tsx";
import {kpiTiles, seriesPoints, stepMs} from "./adapt.ts";
import {CategoriesCard} from "./CategoriesCard.tsx";
import {KpiRow} from "./KpiRow.tsx";
import {MaintenanceNotice} from "./MaintenanceNotice.tsx";
import {CustomRangeDialog, CustomShown, RangeSelect} from "./RangeControls.tsx";
import {RefineChips} from "./RefineChips.tsx";
import {SecurityOverview} from "./SecurityOverview.tsx";
import {PartialBadge} from "./StatCard.tsx";
import {StatsChart} from "./StatsChart.tsx";
import {ActivityTabs, EndpointsCard, GeographyCard} from "./StatsCards.tsx";
import {StatsRuleHost} from "./StatsRuleHost.tsx";
import {chipOf} from "./statsModel.ts";
import {useStatsView} from "./useStatsView.ts";

export function StatisticsScreen() {
  const t = useTranslations("analytics");
  const s = useTranslations("shell");
  const format = useAppFormat();
  const view = useStatsView();
  const [customOpen, setCustomOpen] = useState(false);
  const [ruleDomain, setRuleDomain] = useState<string | null>(null);
  const ruleDialog = useUrlDialog("ruleDialog");

  const status = useAnalyticsStatus();
  const summary = useAnalyticsSummary(view.scope);
  const series = useAnalyticsSeries(view.scope);
  const profiles = useProfiles();

  const endpointChip = chipOf(view.chips, "endpoint");
  const clientChip = chipOf(view.chips, "client");

  // A chip that came from a link has no name yet. The Endpoint's comes from the list of Endpoints, asked for only then; the client's from the
  // Clients card, when its list arrives.
  const endpointId = endpointChip && !endpointChip.label ? endpointChip.value : null;
  const endpoints = useAllEndpoints({}, {enabled: endpointId !== null});
  const {name: nameChip} = view;
  useEffect(() => {
    const found = endpointId ? endpoints.endpoints.find((e) => e.id === endpointId) : undefined;
    if (found) nameChip("endpoint", found.id, found.name);
  }, [endpointId, endpoints.endpoints, nameChip]);
  // A filter or a service chip from a link holds the catalogue's wire id (`filter:12`), which the catalogue names since `wire_id` is on its rows. The
  // catalogue is read only while such a chip has no name; a chip the catalogue cannot name keeps its kind and number.
  const locale = useLocale();
  const filterChip = chipOf(view.chips, "filter");
  const serviceChip = chipOf(view.chips, "service");
  const filterWire = filterChip && !filterChip.label ? filterChip.value : null;
  const serviceWire = serviceChip && !serviceChip.label ? serviceChip.value : null;
  const catalogFilters = useQuery({...catalogFiltersQueryOptions(), enabled: filterWire !== null});
  const catalogServices = useQuery({...catalogServicesQueryOptions(), enabled: serviceWire !== null});
  useEffect(() => {
    const found = filterWire !== null ? catalogFilters.data?.find((f) => f.wire_id !== undefined && String(f.wire_id) === filterWire) : undefined;
    if (found) nameChip("filter", filterWire!, catalogName(found, locale));
  }, [filterWire, catalogFilters.data, locale, nameChip]);
  useEffect(() => {
    const found = serviceWire !== null ? catalogServices.data?.services.find((x) => x.wire_id !== undefined && String(x.wire_id) === serviceWire) : undefined;
    if (found) nameChip("service", serviceWire!, catalogName(found, locale));
  }, [serviceWire, catalogServices.data, locale, nameChip]);
  const clientId = clientChip && !clientChip.label ? clientChip.value : null;
  const nameClient = useCallback(
    (top: AnalyticsTop) => {
      const found = clientId ? top.items.find((i) => i.key === clientId) : undefined;
      if (found?.label) nameChip("client", clientId!, found.label);
    },
    [clientId, nameChip],
  );

  const addRule = useCallback(
    (domain: string) => {
      setRuleDomain(domain);
      ruleDialog.open(ruleDialogValue({kind: "rule", ruleId: null}));
    },
    [ruleDialog],
  );

  const levels = status.data?.levels;
  const aggregateMonths = status.data?.retention.aggregate_months;
  const maintenance = status.data?.state === "unavailable" || hasCode(summary.error, "analytics_unavailable") || hasCode(series.error, "analytics_unavailable");
  const delayed = status.data?.state === "delayed";
  const allOff = levels !== undefined && levels.none > 0 && levels.some === 0 && levels.full === 0;
  const fullOnly = levels !== undefined && levels.some > 0 && levels.full === 0;

  const profileOptions = [
    {id: "all", textValue: t("stats.toolbar.allProfiles"), label: t("stats.toolbar.allProfiles")},
    ...(profiles.data ?? []).map((p) => ({id: p.id, textValue: p.name, label: p.name})),
  ];

  return (
    <>
      <PageHeader icon="statistics" title={s("nav.statistics")} subtitle={s("pages.statistics.subtitle")} helpKey="statistics" />

      <div className="flex flex-col gap-4" data-testid="statistics-page">
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t("stats.toolbar.label")} data-testid="stats-toolbar">
          <MiniSelect
            label={t("stats.toolbar.profile")}
            value={view.profile ?? "all"}
            className="min-w-44 max-w-full"
            onChange={(id) => view.setProfile(id === "all" ? null : id)}
            options={profileOptions}
          />
          <RangeSelect range={view.range} aggregateMonths={aggregateMonths} onPreset={view.choosePreset} onCustom={() => setCustomOpen(true)} />
          {view.range === "custom" ? <CustomShown window={view.window} onPress={() => setCustomOpen(true)} /> : null}
          <Button variant="secondary" onPress={view.refresh} isPending={summary.isFetching || series.isFetching} data-testid="stats-refresh">
            {t("stats.toolbar.refresh")}
          </Button>
        </div>

        <RefineChips chips={view.chips} onRemove={view.unrefine} onClear={view.clear} />

        <MaintenanceNotice notice={status.data?.maintenance} testId="stats-admin-maintenance" />
        {maintenance ? (
          <Alert status="warning" data-testid="stats-maintenance">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{t("maintenance")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {delayed && !maintenance ? (
          <Alert status="warning" data-testid="stats-delayed">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{status.data?.newest_ts ? t("delayed", {time: format.dateTime(status.data.newest_ts * 1000)}) : t("delayed_no_time")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {allOff ? (
          <Alert status="accent" data-testid="stats-none">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{t("none")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}

        {maintenance ? null : (
          <>
            {hasCode(summary.error, "analytics_too_heavy") ? (
              <p className="text-muted text-sm" role="status" data-testid="stats-too-heavy">
                {t("too_heavy")}
              </p>
            ) : summary.isError ? (
              <SectionError error={summary.error} onRetry={() => void summary.refetch()} />
            ) : (
              <KpiRow tiles={summary.data ? kpiTiles(summary.data) : undefined} isLoading={summary.isPending} />
            )}

            <SecurityOverview query={summary} fullOnly={fullOnly} />

            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(18rem,22rem)]">
              <div className="flex min-w-0 flex-col gap-3" data-testid="stats-chart-column">
                <PartialBadge coverage={series.data?.coverage} />
                {series.isError ? (
                  hasCode(series.error, "analytics_unavailable") ? (
                    <p className="text-muted text-sm" role="status">
                      {t("maintenance")}
                    </p>
                  ) : hasCode(series.error, "analytics_too_heavy") ? (
                    <p className="text-muted text-sm" role="status">
                      {t("too_heavy")}
                    </p>
                  ) : (
                    <SectionError error={series.error} onRetry={() => void series.refetch()} />
                  )
                ) : (
                  <StatsChart
                    points={series.data ? seriesPoints(series.data) : undefined}
                    stepMs={series.data ? stepMs(series.data.range.step) : 0}
                    isLoading={series.isPending}
                  />
                )}
              </div>
              <EndpointsCard scope={view.scope} clients={endpointChip !== undefined} fullOnly={fullOnly} onRefine={view.refine} onItems={clientId ? nameClient : undefined} />
            </div>

            <CategoriesCard scope={view.scope} fullOnly={fullOnly} onRefine={view.refine} />
            <ActivityTabs scope={view.scope} fullOnly={fullOnly} onRefine={view.refine} onAddRule={addRule} />
            <GeographyCard scope={view.scope} chips={view.chips} fullOnly={fullOnly} onRefine={view.refine} />

            <p className="text-muted text-xs">{t("do_not_log")}</p>
            {/* The totals count by the action of a query, and a cut one has to carry Bypass (p5 3.1): the page that shows them says so. */}
            <p className="text-muted text-xs" data-testid="stats-cut-note">
              {t("cut_in_totals")}
            </p>
          </>
        )}
      </div>

      <CustomRangeDialog isOpen={customOpen} onClose={() => setCustomOpen(false)} current={view.custom} aggregateMonths={aggregateMonths} onApply={view.chooseCustom} />
      <StatsRuleHost domain={ruleDomain} preferredProfile={view.profile} onDone={() => setRuleDomain(null)} />
    </>
  );
}
