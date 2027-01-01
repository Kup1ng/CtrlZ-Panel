"use client";

import {useAudit, type AuditRow} from "@ctrlz/api-client/admin/hooks/audit.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button, Chip} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {Tech} from "../../data/Tech.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {FieldSelect, type FieldOption} from "../shared/FieldSelect.tsx";
import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {actionMessageKey, AUDIT_ACTIONS, AUDIT_PARAM_KEYS, paramParts} from "./auditView.ts";

// Spec 13.5, T-352. The admin audit log, newest first, read only, loaded by `next_cursor`, with a filter by action. The filter offers the
// actions the server writes (auditView.ts), each with its words; the name stays under the words, in `<Tech>`, because that is what the CLI
// and the API call it. A row's params are small labelled values, and a name this page has no words for is shown as it came. Dates go through
// `useAppFormat` (Jalali in Persian). Everything here is text that React escapes, never HTML.

const ALL = "__all";

export function AuditPage() {
  const t = useTranslations("admin");
  const c = useTranslations("common");
  const format = useAppFormat();
  const [action, setAction] = useState("");

  const audit = useAudit(action);
  const grid = gridState(audit);

  const options = useMemo<FieldOption[]>(() => {
    const word = (name: string) => t(actionMessageKey(name) as never);
    return [
      {id: ALL, textValue: t("audit.filter.all"), label: t("audit.filter.all")},
      ...AUDIT_ACTIONS.map((name) => ({
        id: name,
        textValue: `${word(name)} ${name}`,
        label: (
          <span className="flex min-w-0 flex-col">
            <span>{word(name)}</span>
            <Tech className="text-muted text-xs">{name}</Tech>
          </span>
        ),
      })),
    ];
  }, [t]);

  const columns = useMemo<DataGridColumn<AuditRow>[]>(
    () => [
      {
        id: "action",
        isRowHeader: true,
        header: t("audit.columns.action"),
        minWidth: 220,
        cell: (r) => {
          const key = actionMessageKey(r.action);
          return key ? (
            <span className="flex min-w-0 flex-col" data-testid="audit-action">
              <span className="text-sm">{t(key as never)}</span>
              <Tech className="text-muted text-xs">{r.action}</Tech>
            </span>
          ) : (
            <Tech className="text-sm">{r.action}</Tech>
          );
        },
      },
      {id: "at", header: t("audit.columns.at"), minWidth: 170, cell: (r) => <span className="text-muted text-sm">{format.dateTime(r.at)}</span>},
      {
        id: "admin",
        header: t("audit.columns.admin"),
        minWidth: 150,
        // The name is the admin's own text, so `bdi` isolates its direction. A deleted admin leaves the row with the id alone (spec 13.5), and a row with neither (a system action) shows a dash.
        cell: (r) =>
          r.admin_name ? (
            <bdi className="text-sm [overflow-wrap:anywhere]" data-testid="audit-admin-name">{r.admin_name}</bdi>
          ) : r.admin_id ? (
            <span data-testid="audit-admin-id">
              <Tech className="text-muted text-xs [overflow-wrap:anywhere]">{r.admin_id}</Tech>
            </span>
          ) : (
            <span className="text-muted">—</span>
          ),
      },
      {id: "target", header: t("audit.columns.target"), minWidth: 150, cell: (r) => (r.target ? <Tech className="text-sm [overflow-wrap:anywhere]">{r.target}</Tech> : <span className="text-muted">—</span>)},
      {
        id: "params",
        header: t("audit.columns.params"),
        minWidth: 300,
        cell: (r) => {
          const {parts, hidden} = paramParts(r.params);
          if (parts.length === 0) return <span className="text-muted">—</span>;
          return (
            <ul className="flex max-w-md flex-wrap gap-1" data-testid="audit-params">
              {parts.map((p) => (
                <li key={p.key}>
                  <Chip size="sm" variant="soft" className="max-w-full">
                    <Chip.Label className="[overflow-wrap:anywhere]">
                      <span className="text-muted">{AUDIT_PARAM_KEYS.has(p.key) ? t(`audit.params.${p.key}` as never) : <Tech>{p.key}</Tech>}: </span>
                      {typeof p.value === "boolean" ? c(p.value ? "yes" : "no") : typeof p.value === "number" ? format.number(p.value, {useGrouping: false}) : <Tech>{p.value}</Tech>}
                    </Chip.Label>
                  </Chip>
                </li>
              ))}
              {hidden > 0 ? (
                <li className="text-muted self-center text-xs">{t("audit.moreParams", {count: format.number(hidden)})}</li>
              ) : null}
            </ul>
          );
        },
      },
      {id: "ip", header: t("audit.columns.ip"), minWidth: 130, cell: (r) => (r.ip ? <Tech className="text-sm">{r.ip}</Tech> : <span className="text-muted">—</span>)},
    ],
    [t, c, format],
  );

  return (
    <>
      <PageHeader icon="audit" title={t("pages.audit.title")} subtitle={t("pages.audit.subtitle")} />
      <div className="mb-4 max-w-sm">
        <FieldSelect
          name="action"
          label={t("audit.filter.label")}
          description={t("audit.filter.hint")}
          options={options}
          value={action === "" ? ALL : action}
          onChange={(value) => setAction(value === ALL ? "" : value)}
        />
      </div>
      <PagedGrid
        {...grid}
        label={t("audit.gridLabel")}
        columns={columns}
        getRowId={(r) => String(r.id)}
        minWidth="min-w-[62rem]"
        empty={
          action === ""
            ? {icon: "audit", title: t("audit.empty.title"), description: t("audit.empty.text")}
            : {
                icon: "search",
                title: t("audit.empty.filterTitle"),
                description: t("audit.empty.filterText"),
                action: (
                  <Button variant="secondary" onPress={() => setAction("")}>
                    {t("audit.empty.showAll")}
                  </Button>
                ),
              }
        }
      />
    </>
  );
}
