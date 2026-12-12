"use client";

import type {Me} from "@ctrlz/api-client/session.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";

// AUTH 12.1 and FE 12.1. One muted line: until when the account's own confirmation (the reauth window of D88) stays open. It shows only
// while `Me.security.reauth_until` is present, and says nothing otherwise. The routes of D88's every-time list ignore the window, so the
// line is information, not a promise that nothing will ask: a token made for one of them (AUTH 3.5a) does not move it.

export function ConfirmedUntil({me}: {me: Pick<Me, "security">}) {
  const t = useTranslations("account");
  const format = useAppFormat();
  const until = me.security.reauth_until ? new Date(me.security.reauth_until) : undefined;
  if (!until || Number.isNaN(until.getTime())) return null;
  // The product's zone and the language's own digits, the time of day only: the window is at most two hours long.
  const time = format.time(until);
  return <p className="text-muted text-sm">{t("security.confirmedUntil", {time})}</p>;
}
