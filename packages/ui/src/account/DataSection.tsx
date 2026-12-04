"use client";

import type {Me} from "@ctrlz/api-client/session.ts";
import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {AccountSection, SettingRow} from "./AccountSection.tsx";
import {CleanupRows} from "./CleanupRows.tsx";
import {ClearAnalyticsDialog} from "./ClearAnalyticsDialog.tsx";
import {DeleteAccountDialog} from "./DeleteAccountDialog.tsx";
import {RetentionRow} from "./RetentionRow.tsx";

// P5 8.8: what the account keeps and how it ends, in the order the spec gives: retention (two selects, saved behind the reauth window), the
// automatic cleanup of idle clients and addresses (two selects), Clear Analytics (a tick and the reauth window) and Delete Account (the number,
// the password and code, the choice for the statistics). The two last rows are buttons that open a dialog, in danger colour, and sit at the end
// of the page: nothing here is one tap from a mistake.

export function DataSection({me}: {me: Me}) {
  const t = useTranslations("account");
  const [dialog, setDialog] = useState<"clear" | "delete" | null>(null);
  return (
    <AccountSection id="data" title={t("sections.data")}>
      <RetentionRow />
      <CleanupRows cleanup={me.tenant.cleanup} />
      <SettingRow
        id="clear-analytics"
        label={t("clear.label")}
        description={t("clear.description")}
        control={
          <Button size="sm" variant="danger-soft" aria-label={t("clear.openAria")} onPress={() => setDialog("clear")}>
            {t("clear.open")}
          </Button>
        }
      />
      <SettingRow
        id="delete-account"
        label={t("delete.label")}
        description={t("delete.description")}
        control={
          <Button size="sm" variant="danger-soft" aria-label={t("delete.openAria")} onPress={() => setDialog("delete")}>
            {t("delete.open")}
          </Button>
        }
      />
      {dialog === "clear" ? <ClearAnalyticsDialog onClose={() => setDialog(null)} /> : null}
      {dialog === "delete" ? <DeleteAccountDialog me={me} onClose={() => setDialog(null)} /> : null}
    </AccountSection>
  );
}
