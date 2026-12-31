"use client";

import {useEnrollments} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Alert} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {openSourceDialog} from "./EnrolSourceDialog.tsx";
import {refusedCalls} from "./nodeParts.ts";

// p4-nodes 4.2a item 6: a host that reached the hub with its token from an address other than the written one. It stands above the form,
// not only in its row of the list: the list scrolls sideways on a phone, and this is the one thing the admin has to act on before the
// command runs out. It names both addresses and has one action. The region is always in the page, so a warning that arrives with the next
// poll is announced.

const tech = (chunks: React.ReactNode) => <Tech>{chunks}</Tech>;

export function RefusedCalls() {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const list = useEnrollments();
  const rows = refusedCalls(list.data?.pages.flatMap((p) => p.items) ?? []);
  return (
    <div role="status" aria-live="polite" className="flex max-w-3xl flex-col gap-3 empty:hidden" data-testid="enrol-refused">
      {rows.map((row) => (
        <Alert key={row.id} status="warning" data-testid={`refused-${row.id}`}>
          <Alert.Indicator />
          <Alert.Content className="min-w-0 [overflow-wrap:anywhere]">
            <Alert.Title>{t("enrol.refused.title")}</Alert.Title>
            <Alert.Description>
              {row.bound_ip ? t.rich("enrol.refused.text", {from: row.refused_from, bound: row.bound_ip, tech}) : t.rich("enrol.refused.textNone", {from: row.refused_from, tech})}
            </Alert.Description>
            <p className="text-muted mt-1 text-xs">{t("enrol.refused.made", {when: format.dateTime(row.created_at)})}</p>
            <PrimaryButton size="sm" className="mt-2 self-start" aria-label={t("enrol.refused.allowRow", {ip: row.refused_from})} onPress={() => openSourceDialog(row.id)} data-testid={`allow-${row.id}`}>
              {t("enrol.refused.allow")}
            </PrimaryButton>
          </Alert.Content>
        </Alert>
      ))}
    </div>
  );
}
