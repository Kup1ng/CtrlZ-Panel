"use client";

import {useCatalogFilters, useCatalogSources, useSetSourceEnabled, type FilterRow, type SourceRow} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Switch, toast} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {localName, SOURCE_LOOK, sourceBadges} from "./catalogParts.ts";
import {Block, EmptyBox, Fact, QueryStates, StateChip, Surface} from "./CatalogChrome.tsx";

// p6-catalog 16.1, tab "Filters": every filter with its modes, entries and sources, and under it the source list with licence, age, error and the
// switch. A mode that is unavailable (5.5, 7 item 4) says so in words next to its size. The `base` source has no switch (it cannot be off, 3.2 item 1);
// every other switch is one `admin-fresh` write. A source's last error is a code of OPS 6.6 or a reason of 6.3, read in words when the page has them.

export function FiltersTab() {
  const t = useTranslations("catalog");
  const filters = useCatalogFilters();
  const sources = useCatalogSources();
  const locale = useLocale();
  return (
    <div className="flex flex-col gap-8" data-testid="catalog-filters">
      <Block id="filters" title={t("filters.title")} text={t("filters.text")}>
        <QueryStates query={filters} loadingLabel={t("filters.loading")} rows={2} height="h-40" />
        {filters.data && filters.data.items.length === 0 ? <EmptyBox testId="filters-empty" title={t("filters.empty.title")} text={t("filters.empty.text")} icon="filters" /> : null}
        {filters.data && filters.data.items.length > 0 ? (
          <div className="flex flex-col gap-4" data-testid="filters-list">
            {filters.data.items.map((f) => (
              <FilterCard key={f.slug} filter={f} locale={locale} />
            ))}
          </div>
        ) : null}
      </Block>

      <Block id="sources" title={t("sources.title")} text={t("sources.text")}>
        <QueryStates query={sources} loadingLabel={t("sources.loading")} rows={3} height="h-20" />
        {sources.data && sources.data.items.length === 0 ? <EmptyBox testId="sources-empty" title={t("sources.empty")} icon="filters" /> : null}
        {sources.data && sources.data.items.length > 0 ? (
          <Surface>
            <ul className="divide-separator flex flex-col divide-y" data-testid="sources-list">
              {sources.data.items.map((s) => (
                <SourceItem key={s.id} source={s} />
              ))}
            </ul>
          </Surface>
        ) : null}
      </Block>
    </div>
  );
}

function FilterCard({filter, locale}: {filter: FilterRow; locale: string}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  return (
    <Surface className="flex flex-col gap-3 p-5" testId={`filter-${filter.slug}`}>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-base font-medium">{localName(filter.name, locale)}</h3>
        <Tech className="text-muted text-sm">{filter.slug}</Tech>
      </div>
      <ul className="divide-separator flex flex-col divide-y">
        {filter.modes.map((mode) => (
          <li key={mode.id} className="flex flex-wrap items-center justify-between gap-3 py-3" data-testid={`mode-${filter.slug}-${mode.id}`} data-state={mode.state}>
            <div className="flex min-w-0 flex-col gap-1">
              <Tech className="text-sm font-medium">{mode.id}</Tech>
              <span className="flex flex-wrap gap-x-2">
                {mode.sources.map((s) => (
                  <Tech key={s} className="text-muted text-xs">
                    {s}
                  </Tech>
                ))}
              </span>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-sm">{t("filters.entries", {count: mode.entries, formatted: format.number(mode.entries)})}</span>
              <StateChip color={mode.state === "ok" ? "success" : "warning"} icon={mode.state === "ok" ? "check" : "warning"} label={t(`filters.state.${mode.state}`)} />
            </div>
          </li>
        ))}
      </ul>
    </Surface>
  );
}

function SourceItem({source}: {source: SourceRow}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const errorText = useErrorText();
  const setEnabled = useSetSourceEnabled();
  const {send, pending} = useCheckedWrite();
  const badges = sourceBadges(source);
  const look = SOURCE_LOOK[source.state];

  async function toggle(next: boolean) {
    try {
      await send(() => setEnabled.mutateAsync({id: source.id, enabled: next}));
      toast.success(t(next ? "sources.switchedOn" : "sources.switchedOff", {name: source.id}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  return (
    <li className="grid gap-3 p-4 lg:grid-cols-[minmax(0,1fr)_auto]" data-testid={`source-${source.id}`} data-state={source.state}>
      <div className="flex min-w-0 flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Tech className="text-base font-medium">{source.id}</Tech>
          {badges.map((badge) =>
            badge === "near_limit" ? (
              <StateChip key={badge} color="warning" icon="warning" label={t("sources.state.near_limit")} testId={`source-near-${source.id}`} />
            ) : (
              <StateChip key={badge} color={look.color} icon={look.icon} label={t(`sources.state.${badge as "ok"}`)} testId={`source-state-${source.id}`} />
            ),
          )}
        </div>
        <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label={t("sources.licence")}>
            <Tech>{source.licence}</Tech>
          </Fact>
          <Fact label={t("sources.lastSuccess")}>{source.last_success_at ? format.relative(source.last_success_at) : <span className="text-muted">{t("sources.never")}</span>}</Fact>
          <Fact label={t("sources.lastChecked")}>{source.last_checked_at ? format.relative(source.last_checked_at) : <span className="text-muted">{t("sources.never")}</span>}</Fact>
          <Fact label={t("sources.entries")}>{source.accepted_entries === undefined ? <span className="text-muted">{t("sources.never")}</span> : format.number(source.accepted_entries)}</Fact>
        </dl>
        {source.last_error ? (
          <p className="text-sm text-(--danger-text)" data-testid={`source-error-${source.id}`}>
            {t("sources.lastError", {error: t.has(`sources.errors.${source.last_error}` as never) ? t(`sources.errors.${source.last_error}` as never) : t("sources.errors.unknown")})}{" "}
            <Tech className="text-xs">{source.last_error}</Tech>
            {source.failures > 0 ? <span className="text-muted"> · {t("sources.failures", {count: source.failures})}</span> : null}
          </p>
        ) : null}
      </div>
      <div className="flex items-start">
        {source.required ? (
          <span className="text-muted text-sm" data-testid={`source-required-${source.id}`}>
            {t("sources.required")}
          </span>
        ) : (
          <Switch aria-label={t("sources.switchLabel", {name: source.id})} isSelected={source.enabled} isDisabled={pending} onChange={(next) => void toggle(next)} data-testid={`source-switch-${source.id}`}>
            <Switch.Content className="text-sm">
              <Switch.Control>
                <Switch.Thumb />
              </Switch.Control>
              {source.enabled ? t("sources.on") : t("sources.off")}
            </Switch.Content>
          </Switch>
        )}
      </div>
    </li>
  );
}
