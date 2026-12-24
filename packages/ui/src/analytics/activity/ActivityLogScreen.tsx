"use client";

// /analytics/activity-log (spec p5-analytics 8.7, WF "Activity Log", T-294 to T-302): a full-width search, the filters, the ranges with Real-Time,
// the rows with their selection, Reload, Copy, Export, More Info, Edit log entry, Create rule and Report. The answers of the routes are read by
// the hooks of `analyticsLogs.ts` and the stream by `useRealtime`; the words a row is told in are `logModel.ts`. Clear opens the Account page's dialog
// (`ClearLogButton.tsx`) and More Info's "Test now" runs Domain Test's own run (`TestNowButton.tsx`).

import {copyPlainText} from "@ctrlz/api-client/clipboard.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAnalyticsStatus} from "@ctrlz/api-client/hooks/analytics.ts";
import {exportAnalyticsLogs, LOG_PAGE_SIZES, useAnalyticsLogs, type AnalyticsLogRow, type LogPageSize, type LogScope} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {TIME_ZONE} from "@ctrlz/i18n/locale.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Chip, SearchField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {downloadCsv} from "../../data/download.ts";
import {ruleDialogValue} from "../../dialog/dialogValues.ts";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {useDebouncedValue} from "../../hooks/useDebouncedValue.ts";
import {MiniSelect} from "../../profiles/rules/MiniSelect.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {MaintenanceNotice} from "../MaintenanceNotice.tsx";
import {CustomRangeDialog, CustomShown} from "../RangeControls.tsx";
import {ReportDialog, type ReportContext} from "../ReportDialog.tsx";
import {PartialBadge} from "../StatCard.tsx";
import {ActivityRuleHost, type RuleRequest} from "./ActivityRuleHost.tsx";
import {ClearLogButton} from "./ClearLogButton.tsx";
import {FilterMenu} from "./FilterMenu.tsx";
import {LogCutAlert} from "./LogCutAlert.tsx";
import {LogList} from "./LogList.tsx";
import type {RowMenuAction} from "./LogRowView.tsx";
import {
  actionOf,
  clearTarget,
  countFilters,
  distinctDomains,
  isRuleName,
  feedbackDomain,
  feedbackRef,
  logCutNotice,
  logRangeDisabled,
  reportKindOf,
  rowLine,
  ruleDomains,
  ruleIdOf,
  LOG_RANGE_IDS,
  STAGE_NUMBER,
  type FilterKind,
  type LogRangeId,
} from "./logModel.ts";
import {MoreInfoDialog} from "./MoreInfoDialog.tsx";
import {useFilterOptions} from "./useFilterOptions.tsx";
import {useLogView} from "./useLogView.ts";
import {useRealtime} from "./useRealtime.ts";

const isBlank = (value: string): boolean => value === "";

const MENUS: readonly FilterKind[] = ["endpoint", "client", "action", "protocol", "rcode", "qtype", "filter", "service", "location"];

/** A scope that is never read: the list's query needs one while Real-Time is on, and is switched off then. */
const IDLE_SCOPE_FILTERS = {endpoint: [], client: [], profile: [], action: [], protocol: [], rcode: [], qtype: [], filter: [], service: [], location: []} as const;

export function ActivityLogScreen() {
  const t = useTranslations("analytics");
  const s = useTranslations("shell");
  const c = useTranslations("common");
  const format = useAppFormat();
  const errorText = useErrorText();
  const view = useLogView();
  const ruleDialog = useUrlDialog("ruleDialog");

  const status = useAnalyticsStatus();
  const rawDays = status.data?.retention.raw_days;
  const text = useDebouncedValue(view.text.trim(), 350, isBlank);

  const scope: LogScope | null = useMemo(() => (view.window ? {from: view.window.from, to: view.window.to, filters: view.filters, q: text} : null), [view.window, view.filters, text]);
  const logs = useAnalyticsLogs(scope ?? {from: 0, to: 1, filters: IDLE_SCOPE_FILTERS}, view.limit, {enabled: scope !== null});
  const live = useRealtime({enabled: view.realtime, scope: {filters: view.filters, q: text}});

  const [wantLocations, setWantLocations] = useState(false);
  const options = useFilterOptions({endpoint: view.filters.endpoint, wantLocations});

  const rows: readonly AnalyticsLogRow[] = view.realtime ? live.rows : logs.rows;
  const [customOpen, setCustomOpen] = useState(false);
  const [info, setInfo] = useState<AnalyticsLogRow | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string> | null>(null);
  const [rule, setRule] = useState<{request: RuleRequest; key: number} | null>(null);
  const [report, setReport] = useState<AnalyticsLogRow | null>(null);
  const [exporting, setExporting] = useState(false);

  const filterCount = countFilters(view.filters);
  const levels = status.data?.levels;
  const maintenance = status.data?.state === "unavailable" || hasCode(logs.error, "analytics_unavailable") || (view.realtime && live.status === "unavailable");
  const delayed = status.data?.state === "delayed";
  const noFull = levels !== undefined && levels.full === 0;
  const mixed = levels !== undefined && levels.full > 0 && levels.some + levels.none > 0;
  // The status is polled, so its own time is near enough to now for a notice about whole days.
  const cut = logCutNotice(status.data?.log_rows, view.realtime ? "live" : view.window, Math.floor(status.dataUpdatedAt / 1000));

  // ---- actions ----
  const copy = (value: string) => {
    copyPlainText(value).then(
      () => toast.success(c("copied")),
      () => toast.danger(c("copyFailed")),
    );
  };
  const timeOf = (row: AnalyticsLogRow) => format.dateTime(row.ts * 1000);

  const startRule = (request: RuleRequest) => {
    setRule((current) => ({request, key: (current?.key ?? 0) + 1}));
    ruleDialog.open(ruleDialogValue({kind: "rule", ruleId: request.kind === "existing" ? request.ruleId : null}));
  };

  const onMenu = (row: AnalyticsLogRow, action: RowMenuAction) => {
    if (action === "copy-domain") copy(row.qname);
    else if (action === "copy-row") copy(rowLine(row, timeOf(row)));
    else if (action === "report") setReport(row);
    else {
      // A row that a rule decided opens that rule while it exists; the rest offer a new one.
      if (!isRuleName(row.qname)) {
        toast.warning(t("log.selection.noRuleNames"));
        return;
      }
      const ruleId = ruleIdOf(row);
      if (ruleId && row.profile_id && !row.profile_deleted) startRule({kind: "existing", profileId: row.profile_id, ruleId, hint: row.reason_name ?? row.qname});
      else startRule({kind: "entry", row});
    }
  };

  const selectedRows = useMemo(() => (selected ? rows.filter((r) => selected.has(r.row_id)) : []), [selected, rows]);
  const onPress = (row: AnalyticsLogRow) =>
    setSelected((current) => {
      const next = new Set(current ?? []);
      if (next.has(row.row_id)) next.delete(row.row_id);
      else next.add(row.row_id);
      return current === null && next.size === 0 ? null : next;
    });
  const onToggle = (row: AnalyticsLogRow, on: boolean) =>
    setSelected((current) => {
      const next = new Set(current ?? []);
      if (on) next.add(row.row_id);
      else next.delete(row.row_id);
      return next;
    });

  const createRules = () => {
    const {domains, over, skipped} = ruleDomains(selectedRows);
    if (domains.length === 0) {
      toast.warning(t("log.selection.noRuleNames"));
      return;
    }
    if (over > 0 || skipped > 0) toast.info(t("log.selection.cut", {over, skipped}));
    startRule({kind: "create", domains, preferredProfile: selectedRows.find((r) => r.profile_id && !r.profile_deleted)?.profile_id ?? null});
  };

  const copySelected = () => {
    const {domains} = distinctDomains(selectedRows, Number.MAX_SAFE_INTEGER);
    copy(domains.join("\n"));
  };

  const runExport = async () => {
    if (!scope || exporting) return;
    setExporting(true);
    try {
      const {text: csv, truncated} = await exportAnalyticsLogs(scope, TIME_ZONE);
      downloadCsv("activity-log", csv);
      if (truncated) toast.warning(t("log.export.truncated"));
      else toast.success(t("log.export.done"));
    } catch (error) {
      toast.danger(hasCode(error, "range_outside_retention") ? t("raw_range", {days: rawDays ?? 0}) : hasCode(error, "analytics_unavailable") ? t("maintenance") : errorText(error));
    } finally {
      setExporting(false);
    }
  };

  const reportFor = (row: AnalyticsLogRow) => {
    const kind = reportKindOf(row);
    if (!kind) return null;
    const act = actionOf(row);
    const context: ReportContext = {
      domain: feedbackDomain(row),
      endpoint_id: row.endpoint_id,
      profile_id: row.profile_id,
      action: act === "none" || act === "cut" ? undefined : act,
      stage: STAGE_NUMBER[row.decision_stage],
      ref: feedbackRef(row),
    };
    return {
      kind,
      context,
      facts: [
        {label: t("report.fact.domain"), value: row.qname},
        {label: t("report.fact.endpoint"), value: row.endpoint_name ?? ""},
        ...(row.profile_name ? [{label: t("report.fact.profile"), value: row.profile_name}] : []),
        {label: t("report.fact.result"), value: t(`log.action.${actionOf(row)}`)},
      ],
    };
  };
  const reportNow = report ? reportFor(report) : null;

  const oneEndpoint = view.filters.endpoint.length === 1 ? view.filters.endpoint[0] : undefined;
  // Clear takes the whole account or the one Endpoint the filter names (7.2); the search text counts as a filter here, because it narrows the list too.
  const clearOf = clearTarget(view.filters, view.text);
  const clearName = clearOf.kind === "endpoint" ? options.endpoint.options.find((o) => o.id === clearOf.id)?.textValue : undefined;
  const clearEndpoint = clearOf.kind === "endpoint" && clearName !== undefined ? {id: clearOf.id, name: clearName} : undefined;
  const resetKey = `${view.range}|${scope?.from ?? ""}|${scope?.to ?? ""}|${filterCount}|${text}|${view.limit}`;

  const rangeOptions = [
    ...LOG_RANGE_IDS.map((id: LogRangeId) => {
      const off = logRangeDisabled(id, rawDays);
      return {
        id,
        textValue: t(`log.range.${id}`),
        isDisabled: off,
        label: (
          <span className="flex flex-col">
            <span>{t(`log.range.${id}`)}</span>
            {off ? <span className="text-muted text-xs">{t("raw_range", {days: rawDays ?? 0})}</span> : null}
          </span>
        ),
      };
    }),
    {id: "custom", textValue: t("log.range.custom"), label: t("log.range.custom")},
  ];

  return (
    <>
      <PageHeader icon="activityLog" title={s("nav.activityLog")} subtitle={s("pages.activityLog.subtitle")} helpKey="activityLog" />

      <div className="flex flex-col gap-3" data-testid="activity-log-page">
        <SearchField className="w-full" aria-label={t("log.search.label")} value={view.text} onChange={view.setText} data-testid="log-search">
          <SearchField.Group>
            <SearchField.SearchIcon>
              <Icon name="search" className="size-4" />
            </SearchField.SearchIcon>
            <SearchField.Input placeholder={t("log.search.placeholder")} />
            <SearchField.ClearButton />
          </SearchField.Group>
        </SearchField>
        <p className="text-muted -mt-1 text-xs">{t("log.search.hint")}</p>

        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t("log.toolbar.label")} data-testid="log-toolbar">
          {MENUS.map((kind) => {
            const menu = options[kind];
            const clientBlocked = kind === "client" && oneEndpoint === undefined;
            return (
              <FilterMenu
                key={kind}
                testId={`filter-${kind}`}
                label={t(`log.filters.${kind}`)}
                options={menu.options}
                isLoading={menu.isLoading}
                selected={view.filters[kind].map(String)}
                isDisabled={clientBlocked}
                hint={clientBlocked ? t("log.filter.clientHint") : undefined}
                searchable={kind !== "action" && kind !== "protocol" && kind !== "rcode"}
                onOpen={kind === "location" ? () => setWantLocations(true) : undefined}
                onChange={(ids) => view.setKind(kind, kind === "qtype" || kind === "filter" || kind === "service" || kind === "location" ? ids.map(Number) : ids)}
              />
            );
          })}
          {filterCount > 0 ? (
            <Button size="sm" variant="ghost" onPress={view.clearFilters} data-testid="filters-clear">
              {t("log.filter.clearAll")}
            </Button>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2" data-testid="log-range-row">
          <MiniSelect
            label={t("log.range.label")}
            value={view.range}
            className="min-w-44"
            onChange={(id) => (id === "custom" ? setCustomOpen(true) : view.choosePreset(id as LogRangeId))}
            options={rangeOptions}
          />
          {view.range === "custom" && view.window ? <CustomShown window={view.window} onPress={() => setCustomOpen(true)} /> : null}
          <Button
            variant="secondary"
            size="sm"
            isDisabled={view.realtime}
            isPending={logs.isFetching && !logs.isFetchingNextPage}
            onPress={() => {
              view.reload();
              void logs.refetch();
            }}
            data-testid="log-reload"
          >
            {t("log.reload")}
          </Button>
          <MiniSelect
            label={t("log.list.pageSize")}
            value={String(view.limit)}
            className="min-w-24"
            isDisabled={view.realtime}
            onChange={(v) => view.setLimit(Number(v) as LogPageSize)}
            options={LOG_PAGE_SIZES.map((n) => ({id: String(n), textValue: format.number(n), label: t("log.list.perPage", {count: n})}))}
          />
          <div className="ms-auto flex flex-wrap items-center gap-2">
            <Button size="sm" variant="tertiary" isDisabled={view.realtime || rows.length === 0 || exporting} isPending={exporting} onPress={() => void runExport()} data-testid="log-export">
              <Icon name="download" className="size-4" />
              <span>{t("log.export.button")}</span>
            </Button>
            <ClearLogButton
              target={clearOf}
              endpoint={clearEndpoint}
              onCleared={() => {
                // The Real-Time rows are not in the query cache, and a selection or More Info would keep showing a cleared row.
                live.clear();
                setSelected(null);
                setInfo(null);
              }}
            />
          </div>
        </div>

        <MaintenanceNotice notice={status.data?.maintenance} testId="log-admin-maintenance" />
        {maintenance ? (
          <Alert status="warning" data-testid="log-maintenance-banner">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{t("maintenance")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        {delayed && !maintenance ? (
          <Alert status="warning" data-testid="log-delayed">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Description>{status.data?.newest_ts ? t("delayed", {time: format.dateTime(status.data.newest_ts * 1000)}) : t("delayed_no_time")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
        <LogCutAlert notice={cut} />
        {noFull || mixed ? (
          <p className="text-muted text-sm" role="status" data-testid="log-level-note">
            {noFull ? t("log_full_only") : t("log_mixed")}
          </p>
        ) : null}
        <PartialBadge coverage={view.realtime ? undefined : logs.coverage} />

        {view.realtime ? (
          <div className="bg-surface-secondary flex flex-wrap items-center gap-2 rounded-(--radius) px-3 py-2" data-testid="live-bar" data-status={live.status} role="group" aria-label={t("log.live.label")}>
            <span className="min-w-0 flex-1 text-sm" role="status" data-testid="live-status">
              {live.status === "limit" ? t("log.live.limit", {max: status.data?.realtime.max ?? 0}) : t(`log.live.${live.status}`)}
            </span>
            {live.status === "limit" || live.status === "session" || live.status === "unavailable" || live.status === "error" ? (
              <Button size="sm" variant="secondary" onPress={live.retry} data-testid="live-retry">
                {c("retry")}
              </Button>
            ) : live.isPaused ? (
              <Button size="sm" variant="secondary" onPress={live.resume} data-testid="live-resume">
                {t("log.live.resume")}
              </Button>
            ) : (
              <Button size="sm" variant="secondary" onPress={live.pause} data-testid="live-pause">
                {t("log.live.pause")}
              </Button>
            )}
          </div>
        ) : null}

        {selected !== null ? (
          <div className="bg-surface sticky top-0 z-20 flex flex-wrap items-center gap-2 rounded-(--radius) px-3 py-2 shadow-surface" role="toolbar" aria-label={t("log.selection.label")} data-testid="log-selection-bar">
            <Chip size="sm" variant="soft" aria-live="polite">
              <Chip.Label>{c("count.selected", {count: selectedRows.length})}</Chip.Label>
            </Chip>
            <Button size="sm" variant="ghost" onPress={() => setSelected(new Set(rows.map((r) => r.row_id)))} data-testid="select-page">
              {t("log.selection.page")}
            </Button>
            <div className="ms-auto flex flex-wrap items-center gap-1">
              <Button size="sm" variant="ghost" isDisabled={selectedRows.length === 0} onPress={createRules} data-testid="create-rule">
                <Icon name="plus" className="size-4" />
                <span>{t("log.selection.createRule")}</span>
              </Button>
              <Button size="sm" variant="ghost" isDisabled={selectedRows.length === 0} onPress={copySelected} data-testid="copy-selected">
                <Icon name="copy" className="size-4" />
                <span>{c("copy")}</span>
              </Button>
              <Button isIconOnly size="sm" variant="ghost" aria-label={c("selection.clear")} onPress={() => setSelected(null)}>
                <Icon name="close" className="size-4" />
              </Button>
            </div>
          </div>
        ) : null}

        <LogList
          label={t("log.list.label")}
          rows={rows}
          isPending={view.realtime ? false : logs.isPending}
          error={view.realtime ? undefined : logs.error}
          rawDays={rawDays}
          empty={view.realtime ? {title: t("log.empty.liveTitle"), text: t("log.empty.liveText")} : {title: t("log.empty.title"), text: filterCount > 0 || text !== "" ? t("log.empty.filtered") : t("log.empty.text")}}
          onRetry={() => void logs.refetch()}
          hasMore={!view.realtime && logs.hasNextPage}
          isFetchingMore={logs.isFetchingNextPage}
          onLoadMore={() => void logs.fetchNextPage()}
          resetKey={resetKey}
          isSelecting={selected !== null}
          isSelected={(id) => selected?.has(id) ?? false}
          onPress={onPress}
          onToggle={onToggle}
          onInfo={setInfo}
          onMenu={onMenu}
        />
        {view.realtime && rows.length >= 500 ? (
          <p className="text-muted text-xs" role="status">
            {t("log.live.kept", {count: format.number(500)})}
          </p>
        ) : null}
        <p className="text-muted text-xs">{t("do_not_log")}</p>
      </div>

      <CustomRangeDialog
        isOpen={customOpen}
        onClose={() => setCustomOpen(false)}
        current={view.custom}
        // The calendar's floor is whole months of 30 days; the raw log's days are the same measure.
        aggregateMonths={rawDays === undefined ? undefined : rawDays / 30}
        onApply={view.chooseCustom}
      />
      <MoreInfoDialog row={info} onClose={() => setInfo(null)} />
      <ActivityRuleHost key={rule?.key ?? 0} request={rule?.request ?? null} onDone={() => setRule(null)} />
      {reportNow ? <ReportDialog isOpen source="activity_log" onClose={() => setReport(null)} kind={reportNow.kind} context={reportNow.context} facts={reportNow.facts} /> : null}
    </>
  );
}
