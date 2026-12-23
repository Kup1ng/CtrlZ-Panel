"use client";

import {SERVICE_FLAGS, useCatalogServices, useCheckServices, type ServiceFlag, type ServiceRow} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {ServiceLogo} from "@ctrlz/icons/ServiceLogo.tsx";
import {Button, toast} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useDebouncedValue} from "../../hooks/useDebouncedValue.ts";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {serviceDialogValue} from "./catalogParts.ts";
import {Block, categoryName, EmptyBox, QueryStates, StateChip, Surface, useTrackedRequest} from "./CatalogChrome.tsx";
import {ADD_SERVICE_DIALOG, ServiceDialogs} from "./ServiceDialogs.tsx";

// p6-catalog 16.1, tab "Services": search (the page header's field), category, state and flag filters, a row for each service with its logo or letter,
// and the panel of one (ServiceDialogs). The flags are the review list of 8.5: dead domains, domains registered again, Persian names nobody has read,
// and services with one domain. "Check domains now" asks the worker for a pass (`POST /catalog/services:check`) and follows the request.

const ALL = "all";
// The box shows what is typed; the list asks for what was typed a moment ago, so a name typed in the 1,000-service list is one request and not one per key.
const SEARCH_DELAY_MS = 300;
const isBlank = (value: string): boolean => value === "";

export function ServicesTab({q, onClearQuery}: {q: string; onClearQuery: () => void}) {
  const t = useTranslations("catalog");
  const dialog = useUrlDialog("dialog");
  const [category, setCategory] = useState("");
  const [state, setState] = useState("");
  const [flag, setFlag] = useState<ServiceFlag | "">("");
  const searched = useDebouncedValue(q.trim(), SEARCH_DELAY_MS, isBlank);
  const query = useCatalogServices({q: searched, category, state, flag});
  const check = useCheckServices();
  const {send, pending} = useCheckedWrite();
  const errorText = useErrorText();
  const tracked = useTrackedRequest();
  const locale = useLocale();
  const pages = query.data?.pages ?? [];
  const rows = pages.flatMap((p) => p.items);
  const categories = pages[0]?.categories ?? [];
  const filtered = q.trim() !== "" || category !== "" || state !== "" || flag !== "";

  async function checkNow() {
    try {
      tracked.track(await send(() => check.mutateAsync()));
      toast.success(t("services.checkAsked"));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }
  function clear() {
    onClearQuery();
    setCategory("");
    setState("");
    setFlag("");
  }

  return (
    <div className="flex flex-col gap-6" data-testid="catalog-services">
      <Block
        id="services"
        title={t("services.title")}
        text={t("services.text")}
        actions={
          <>
            <Button size="sm" variant="tertiary" isPending={pending} onPress={() => void checkNow()} data-testid="services-check">
              <Icon name="check" className="size-4" />
              {t("services.check")}
            </Button>
            <Button size="sm" variant="secondary" onPress={() => dialog.open(ADD_SERVICE_DIALOG)} data-testid="services-add">
              <Icon name="plus" className="size-4" />
              {t("services.add.open")}
            </Button>
          </>
        }
      >
        {tracked.note}
        <div className="grid gap-3 sm:grid-cols-2">
          <FieldSelect
            label={t("services.filters.category")}
            value={category || ALL}
            onChange={(v) => setCategory(v === ALL ? "" : v)}
            options={[{id: ALL, label: t("services.filters.all"), textValue: t("services.filters.all")}, ...categories.map((c) => ({id: c.id, label: categoryName(categories, c.id, locale), textValue: categoryName(categories, c.id, locale)}))]}
          />
          <FieldSelect
            label={t("services.filters.state")}
            value={state || ALL}
            onChange={(v) => setState(v === ALL ? "" : v)}
            options={[ALL, "available", "deprecated"].map((id) => ({id, label: id === ALL ? t("services.filters.all") : t(`services.state.${id as "available"}`), textValue: id === ALL ? t("services.filters.all") : t(`services.state.${id as "available"}`)}))}
          />
        </div>
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t("services.filters.review")} data-testid="services-flags">
          <span className="text-muted text-sm">{t("services.filters.review")}</span>
          {SERVICE_FLAGS.map((f) => (
            <Button key={f} size="sm" variant={flag === f ? "secondary" : "ghost"} aria-pressed={flag === f} onPress={() => setFlag(flag === f ? "" : f)} data-testid={`services-flag-${f}`}>
              {t(`services.flags.${f}`)}
            </Button>
          ))}
        </div>
        <QueryStates query={query} loadingLabel={t("services.loading")} rows={4} height="h-20" />
        {query.data && rows.length === 0 ? (
          <EmptyBox
            testId="services-empty"
            title={filtered ? t("services.empty.filteredTitle") : t("services.empty.title")}
            text={filtered ? t("services.empty.filteredText") : t("services.empty.text")}
            icon="services"
            action={
              filtered ? (
                <Button size="sm" variant="secondary" onPress={clear}>
                  {t("services.empty.clear")}
                </Button>
              ) : undefined
            }
          />
        ) : null}
        {rows.length > 0 ? (
          <Surface>
            <ul className="divide-separator flex flex-col divide-y" data-testid="services-list" aria-label={t("services.listLabel")}>
              {rows.map((row) => (
                <ServiceItem key={row.slug} row={row} categories={categories} onOpen={() => dialog.open(serviceDialogValue(row.slug))} />
              ))}
            </ul>
          </Surface>
        ) : null}
        {query.hasNextPage ? (
          <Button variant="secondary" className="self-center" isPending={query.isFetchingNextPage} onPress={() => void query.fetchNextPage()}>
            {t("services.more")}
          </Button>
        ) : null}
      </Block>
      <ServiceDialogs dialog={dialog} categories={categories} />
    </div>
  );
}

function ServiceItem({row, categories, onOpen}: {row: ServiceRow; categories: {id: string; name_fa: string; name_en: string}[]; onOpen: () => void}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const locale = useLocale();
  const name = locale === "fa" ? row.name_fa : row.name_en;
  const other = locale === "fa" ? row.name_en : row.name_fa;
  return (
    <li className="flex flex-wrap items-center gap-3 p-4" data-testid={`service-${row.slug}`} data-state={row.state}>
      <ServiceLogo service={row.slug} logo={row.logo} name={row.name_en} />
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">{name}</span>
          <span className="text-muted text-sm" dir="auto">
            {other}
          </span>
          <Tech className="text-muted text-xs">{row.slug}</Tech>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted">{categoryName(categories, row.category_id, locale)}</span>
          <span className="text-muted">·</span>
          <span className="text-muted">{t("services.domainCount", {count: row.domain_count, formatted: format.number(row.domain_count)})}</span>
          {row.state === "deprecated" ? <StateChip color="warning" icon="warning" label={t("services.state.deprecated")} /> : null}
          {row.iranian ? <StateChip color="accent" label={t("services.iranian")} /> : null}
          {row.origin === "admin" ? <StateChip color="default" label={t("services.origin.admin")} /> : null}
          {row.flags.map((f) => (
            <StateChip key={f} color={f === "one_domain" ? "default" : "warning"} icon={f === "one_domain" ? undefined : "warning"} label={t(`services.flags.${f}`)} testId={`service-flag-${row.slug}-${f}`} />
          ))}
        </div>
      </div>
      <Button size="sm" variant="tertiary" onPress={onOpen} data-testid={`service-open-${row.slug}`}>
        {t("services.open")}
      </Button>
    </li>
  );
}
