"use client";

import {useMe} from "@ctrlz/api-client/hooks/me.ts";
import {useTranslations} from "next-intl";

import {Tech} from "../data/Tech.tsx";

// The account code (spec p3 4.6 Migration item 7, 7.5): six characters that our claim link pages show, so a person can tell that a page connects
// *their* account. It is shown for good in the panel: in the bar of the phone, in a strip at the top of every page on a wider screen (whatever the
// sidebar's state, so the person can always compare, W-r1-7 and W-r1-9), and on the account page. It is not a secret and carries no personal data, so
// it is plain text in `Tech` (left to right, selectable). Nothing is drawn until the account is read.

/** `phone` is in the bar that only a narrow screen shows, `desktop` in the strip that only a wide one shows: two places, so each has its own test id. */
export function AccountCode({placement, className}: {placement: "phone" | "desktop"; className?: string}) {
  const t = useTranslations("shell");
  const code = useMe().data?.tenant.account_code;
  if (!code) return null;
  return (
    <span className={["shell-account-code", className ?? ""].filter(Boolean).join(" ")} data-testid={`account-code-${placement}`}>
      <span className="shell-account-code__label">{t("accountCode.label")}</span>
      <Tech className="shell-account-code__value">{code}</Tech>
    </span>
  );
}
