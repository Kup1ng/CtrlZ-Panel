"use client";

import {ERASURE_STATES, useErasures, type AdminErasure, type ErasureState} from "@ctrlz/api-client/admin/hooks/erasures.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Chip} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {erasureHasUser, erasureSteps} from "../tenants/tenantParts.ts";

// p7-admin-ops 5.5: the erasures of accounts, newest first, with the steps of each and their times. A row holds random ids and times and nothing else, and it
// outlives the account (so the link to the user is only offered while the erasure is open: a done one has no account to open).

export function ErasuresPage() {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const [state, setState] = useState<ErasureState | "all">("all");
  const erasures = useErasures(state === "all" ? "" : state);
  const grid = gridState(erasures);

  const columns = useMemo<DataGridColumn<AdminErasure>[]>(
    () => [
      {
        id: "tenant",
        isRowHeader: true,
        header: t("erasures.columns.tenant"),
        minWidth: 200,
        cell: (e) =>
          erasureHasUser(e) ? (
            <Link href={`/users/${e.tenant_id}`} className="underline underline-offset-2" data-testid={`erasure-link-${e.id}`}>
              <Tech className="text-xs">{e.tenant_id}</Tech>
            </Link>
          ) : (
            <Tech className="text-xs">{e.tenant_id}</Tech>
          ),
      },
      {
        id: "state",
        header: t("erasures.columns.state"),
        minWidth: 150,
        cell: (e) => {
          const id = e.undone_at ? "undone" : e.done_at ? "done" : e.overdue ? "overdue" : "open";
          return (
            <Chip size="sm" variant="soft" color={id === "done" ? "success" : id === "overdue" ? "danger" : id === "undone" ? "default" : "warning"} data-state={id}>
              <Chip.Label>{t(`erasures.state.${id}`)}</Chip.Label>
            </Chip>
          );
        },
      },
      {
        id: "steps",
        header: t("erasures.columns.steps"),
        minWidth: 260,
        cell: (e) => {
          const steps = erasureSteps(e);
          return (
            <span className="text-sm" data-testid={`erasure-steps-${e.id}`}>
              {t("erasures.stepsOf", {done: format.number(steps.filter((s) => s.at !== undefined).length), total: format.number(steps.length)})}
            </span>
          );
        },
      },
      {id: "by", header: t("erasures.columns.by"), minWidth: 110, cell: (e) => <span className="text-sm">{t(`tenant.erasure.by_${e.requested_by}`)}</span>},
      {id: "keep", header: t("erasures.columns.keep"), minWidth: 130, cell: (e) => <span className="text-sm">{t(e.keep_analytics ? "tenant.yes" : "tenant.no")}</span>},
      {id: "requested", header: t("erasures.columns.requested"), minWidth: 160, cell: (e) => <span className="text-muted text-sm">{format.dateTime(e.requested_at)}</span>},
    ],
    [t, format],
  );

  return (
    <>
      <PageHeader icon="trash" title={t("erasures.title")} subtitle={t("erasures.subtitle")} />
      <div className="mb-4 max-w-56" data-testid="erasures-filter">
        <FieldSelect
          name="state"
          label={t("erasures.filter")}
          value={state}
          onChange={(next) => setState(next as ErasureState | "all")}
          options={[{id: "all", label: t("erasures.all"), textValue: t("erasures.all")}, ...ERASURE_STATES.map((id) => ({id, label: t(`erasures.filterState.${id}`), textValue: t(`erasures.filterState.${id}`)}))]}
        />
      </div>
      <PagedGrid
        {...grid}
        label={t("erasures.gridLabel")}
        columns={columns}
        getRowId={(e) => e.id}
        minWidth="min-w-[52rem]"
        empty={{icon: "trash", title: t("erasures.empty.title"), description: t("erasures.empty.text")}}
      />
    </>
  );
}
