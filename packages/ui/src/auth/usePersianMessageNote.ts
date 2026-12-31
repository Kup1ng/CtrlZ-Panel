"use client";

import {useLocale, useTranslations} from "next-intl";

/**
 * Every text message is sent in Persian (p1-auth 9.9, D167 item 16), so a reader of the English interface is told what to look for
 * beside the field that takes its code. Nothing is said to a Persian reader, who reads the message as it is.
 */
export function usePersianMessageNote(): string | undefined {
  const t = useTranslations("auth");
  return useLocale() === "fa" ? undefined : t("fields.otp.persianMessage");
}
