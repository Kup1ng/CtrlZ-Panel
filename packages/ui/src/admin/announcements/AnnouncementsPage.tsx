"use client";

import {useAnnouncements, useCancelAnnouncement, type AdminAnnouncement, type AnnouncementState} from "@ctrlz/api-client/admin/hooks/announcements.ts";
import {usePlans} from "@ctrlz/api-client/admin/hooks/plans.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip, Tabs} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {useSearchParams} from "next/navigation";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {urlWith} from "../../dialog/useUrlDialog.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {AnnouncementForm} from "./AnnouncementForm.tsx";
import {canEditAnnouncement} from "./announcementParts.ts";
import {MaintenancePanel} from "./MaintenancePanel.tsx";

// p7-admin-ops 8.1 and 8.3: announcements in three tabs by state and the maintenance banner in a fourth. A scheduled or live announcement is edited (after the start only
// the texts and the end) and cancelled with a confirm; an ended one is history. The delivery is P1's (the bell polls, `banner` also shows in the stack until read).

const TABS = ["scheduled", "live", "ended", "maintenance"] as const;
type Tab = (typeof TABS)[number];
const tabOf = (value: string | null): Tab => ((TABS as readonly string[]).includes(value ?? "") ? (value as Tab) : "scheduled");

type Ask = {kind: "form"; announcement: AdminAnnouncement | null} | {kind: "cancel"; announcement: AdminAnnouncement};

export function AnnouncementsPage() {
  const t = useTranslations("p7");
  const tab = tabOf(useSearchParams().get("tab"));
  const selectTab = (next: Tab) => window.history.replaceState(null, "", urlWith(window.location.href, "tab", next === "scheduled" ? null : next));
  const [ask, setAsk] = useState<Ask | null>(null);

  return (
    <>
      <PageHeader icon="bell" title={t("announcements.title")} subtitle={t("announcements.subtitle")} onCreate={() => setAsk({kind: "form", announcement: null})} createLabel={t("announcements.create")} />
      <Tabs selectedKey={tab} onSelectionChange={(key) => selectTab(key as Tab)} className="w-full">
        <Tabs.ListContainer className="overflow-x-auto">
          <Tabs.List aria-label={t("announcements.tabs.label")}>
            {TABS.map((id) => (
              <Tabs.Tab key={id} id={id}>
                {t(`announcements.tabs.${id}`)}
                <Tabs.Indicator />
              </Tabs.Tab>
            ))}
          </Tabs.List>
        </Tabs.ListContainer>
        {TABS.map((id) => (
          <Tabs.Panel key={id} id={id} className="pt-6">
            {id === "maintenance" ? <MaintenancePanel /> : tab === id ? <AnnouncementList state={id} onAsk={setAsk} /> : null}
          </Tabs.Panel>
        ))}
      </Tabs>
      {ask?.kind === "form" ? <AnnouncementForm announcement={ask.announcement} onClose={() => setAsk(null)} /> : null}
      {ask?.kind === "cancel" ? <CancelDialog announcement={ask.announcement} onClose={() => setAsk(null)} /> : null}
    </>
  );
}

function AnnouncementList({state, onAsk}: {state: Exclude<Tab, "maintenance">; onAsk: (ask: Ask) => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const plans = usePlans();
  const list = useAnnouncements(state satisfies AnnouncementState);
  const grid = gridState(list);

  const columns = useMemo<DataGridColumn<AdminAnnouncement>[]>(
    () => [
      {
        id: "title",
        isRowHeader: true,
        header: t("announcements.columns.title"),
        minWidth: 240,
        cell: (a) => (
          <span className="flex min-w-0 flex-col">
            <bdi dir="auto" className="text-sm font-medium [overflow-wrap:anywhere]">
              {a.title || a.body}
            </bdi>
            {a.title ? (
              <bdi dir="auto" className="text-muted line-clamp-1 text-xs">
                {a.body}
              </bdi>
            ) : null}
          </span>
        ),
      },
      {
        id: "audience",
        header: t("announcements.columns.audience"),
        minWidth: 170,
        cell: (a) =>
          a.audience === "plan" ? (
            <span className="text-sm">
              {t("announcements.audience.plan")}: <bdi dir="auto">{plans.data?.items.find((p) => p.id === a.plan_id)?.name ?? a.plan_id}</bdi>
            </span>
          ) : a.audience === "tenant" && a.tenant_id ? (
            <Link href={`/users/${a.tenant_id}`} className="text-sm underline underline-offset-2">
              {t("announcements.audience.tenant")}: <Tech className="text-xs">{a.tenant_id.slice(0, 8)}</Tech>
            </Link>
          ) : (
            <span className="text-sm">{t("announcements.audience.all")}</span>
          ),
      },
      {
        id: "kind",
        header: t("announcements.columns.kind"),
        minWidth: 170,
        cell: (a) => (
          <span className="flex flex-wrap gap-1.5">
            <Chip size="sm" variant="soft" color={a.severity === "warning" ? "warning" : "default"}>
              <Chip.Label>{t(`announcements.severity.${a.severity}`)}</Chip.Label>
            </Chip>
            {a.banner ? (
              <Chip size="sm" variant="soft" color="accent">
                <Chip.Label>{t("announcements.bannerChip")}</Chip.Label>
              </Chip>
            ) : null}
          </span>
        ),
      },
      {id: "starts", header: t("announcements.columns.starts"), minWidth: 160, cell: (a) => <span className="text-muted text-sm">{format.dateTime(a.starts_at)}</span>},
      {id: "ends", header: t("announcements.columns.ends"), minWidth: 160, cell: (a) => <span className="text-muted text-sm">{a.ends_at ? format.dateTime(a.ends_at) : t("announcements.noEnd")}</span>},
      {
        id: "actions",
        header: <span className="sr-only">{t("announcements.columns.actions")}</span>,
        width: 190,
        minWidth: 190,
        align: "end",
        cell: (a) =>
          canEditAnnouncement(a.state) ? (
            <span className="flex flex-wrap justify-end gap-2">
              <Button size="sm" variant="secondary" onPress={() => onAsk({kind: "form", announcement: a})} data-testid={`announcement-edit-${a.id}`}>
                <Icon name="edit" className="size-4" />
                {t("announcements.edit")}
              </Button>
              <Button size="sm" variant="danger-soft" onPress={() => onAsk({kind: "cancel", announcement: a})} data-testid={`announcement-cancel-${a.id}`}>
                {t("announcements.cancel")}
              </Button>
            </span>
          ) : a.state === "cancelled" ? (
            <span className="text-muted text-xs">{t("announcements.cancelled")}</span>
          ) : null,
      },
    ],
    [t, format, plans.data, onAsk],
  );

  return (
    <PagedGrid
      {...grid}
      label={t(`announcements.gridLabel.${state}`)}
      columns={columns}
      getRowId={(a) => a.id}
      minWidth="min-w-[58rem]"
      empty={{icon: "bell", title: t(`announcements.empty.${state}.title`), description: t(`announcements.empty.${state}.text`)}}
    />
  );
}

function CancelDialog({announcement, onClose}: {announcement: AdminAnnouncement; onClose: () => void}) {
  const t = useTranslations("p7");
  const cancel = useCancelAnnouncement();
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="danger"
      icon={<Icon name="close" className="size-5" />}
      title={t("announcements.cancelDialog.title")}
      confirmLabel={t("announcements.cancelDialog.confirm")}
      testId="announcement-cancel-confirm"
      run={() => cancel.mutateAsync(announcement.id)}
    >
      <p className="text-sm">{t(announcement.state === "live" ? "announcements.cancelDialog.live" : "announcements.cancelDialog.scheduled")}</p>
      <bdi dir="auto" className="text-muted text-sm [overflow-wrap:anywhere]">
        {announcement.title || announcement.body}
      </bdi>
    </ActionDialog>
  );
}
