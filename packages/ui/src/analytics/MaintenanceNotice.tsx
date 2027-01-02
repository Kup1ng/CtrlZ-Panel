"use client";

import {Alert} from "@heroui/react";
import type {AnalyticsStatus} from "@ctrlz/api-client/hooks/analytics.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";

// p7-admin-ops 8.3: the banner an admin switched on (`GET /analytics/status` `maintenance`). Statistics, Activity Log and Domain Test show it above the
// content, with the admin's words and then the one fixed sentence that DNS filtering is not affected, so a text that forgets to say it does not leave a
// person wondering. It announces and stops nothing: the automatic state of the page (T-126) is separate and can show beside it. The text is the admin's,
// in the person's own language when the admin wrote it (the API picks it), so it takes its own direction.

export function MaintenanceNotice({notice, testId = "admin-maintenance"}: {notice: AnalyticsStatus["maintenance"]; testId?: string}) {
  const t = useTranslations("errors");
  const format = useAppFormat();
  if (!notice) return null;
  return (
    <Alert status="warning" data-testid={testId}>
      <Alert.Indicator />
      <Alert.Content className="min-w-0">
        <Alert.Description dir="auto" className="whitespace-pre-wrap [overflow-wrap:anywhere]" data-testid={`${testId}-text`}>
          {notice.text}
        </Alert.Description>
        <Alert.Description>
          {t("banners.maintenance.notAffected")}
          {notice.until ? ` ${t("banners.maintenance.until", {time: format.dateTime(notice.until)})}` : ""}
        </Alert.Description>
      </Alert.Content>
    </Alert>
  );
}
