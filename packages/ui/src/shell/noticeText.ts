"use client";

import {usePublicConfig} from "@ctrlz/api-client/hooks/config.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";
import {useCallback} from "react";

import type {BellEntry} from "./useBellData.ts";

// The words of a notification, one place for the bell and the banners (spec 8.5, 8.8): `shell.bell.kinds.<kind>.title|text`.
// `when` is added to the params of every notice: the date of the notice, formatted in the person's language and calendar,
// for the texts that say when something happened (the two security notices). `sms` is `off` while the service sends no text
// messages, for the one text whose advice would otherwise lead to a code that never comes. A text that uses neither ignores them.

export type NoticeText = {title: string; body: string | undefined; known: boolean};

/** The kinds whose words use `sms`. A test keeps this equal to the catalogues of both languages. */
export const SMS_WORDED_KINDS: ReadonlySet<string> = new Set(["passkey_added"]);

/** `entries` are the notices the caller is going to put into words. */
export function useNoticeText(entries: ReadonlyArray<{kind?: string}>): (entry: Pick<BellEntry, "kind" | "params" | "createdAt">) => NoticeText {
  const t = useTranslations("shell");
  const format = useAppFormat();
  // Every user of this hook is the panel's (the admin shell has no bell), so the panel's public configuration is the one to ask. Only
  // when a notice has words that depend on it: the banners are on every page and ask for no more than they show.
  const needsConfig = entries.some((n) => n.kind !== undefined && SMS_WORDED_KINDS.has(n.kind));
  const smsOff = usePublicConfig({enabled: needsConfig}).data?.sms_available === false;
  return useCallback(
    (entry) => {
      const base = `bell.kinds.${entry.kind}`;
      // An unknown kind (an older client meets a newer server) gets a generic title and no text, so it never breaks the list.
      if (entry.kind && t.has(`${base}.title` as never)) {
        const params = {...entry.params, when: format.dateTime(entry.createdAt), sms: smsOff ? "off" : "on"};
        return {title: t(`${base}.title` as never, params as never), body: t(`${base}.text` as never, params as never), known: true};
      }
      return {title: t("bell.generic"), body: undefined, known: false};
    },
    [t, format, smsOff],
  );
}
