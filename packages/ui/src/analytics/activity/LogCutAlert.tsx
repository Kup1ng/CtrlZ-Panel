"use client";

import {Alert} from "@heroui/react";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";

import type {LogCutNotice} from "./logModel.ts";

// The one notice of a cut day on the Activity Log (p5-analytics 5.6): a list that is short of rows must say why, and that the counts
// are not. A cut by the disk does not blame the plan, and only a cut of today by the plan has a time: when its daily limit starts over,
// said as that and not as the time the log comes back, which a raised limit brings forward.

export function LogCutAlert({notice}: {notice: LogCutNotice | null}) {
  const t = useTranslations("analytics");
  const format = useAppFormat();
  if (!notice) return null;
  return (
    <Alert status="warning" data-testid="log-cut" data-kind={notice.kind}>
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Description>
          {notice.kind === "none" ? t("log.cut.none") : t(`log.cut.${notice.kind}`, {day: format.date(notice.day * 1000)})}
          {notice.kind === "plan" && notice.resumesAt !== undefined ? ` ${t("log.cut.resumes", {time: format.time(notice.resumesAt * 1000)})}` : null}
        </Alert.Description>
      </Alert.Content>
    </Alert>
  );
}
