"use client";

import type {Me} from "@ctrlz/api-client/session.ts";
import {useTranslations} from "next-intl";

import {Tech} from "../data/Tech.tsx";
import {InlineEditRow} from "../forms/InlineEditRow.tsx";

// The account code (D82, spec p3 4.6 Migration item 7): read only, with the one line that tells what it is for. It never changes and is not a secret.
export function AccountCodeRow({me}: {me: Me}) {
  const t = useTranslations("account");
  return <InlineEditRow id="account-code" label={t("code.label")} value={<Tech>{me.tenant.account_code}</Tech>} description={t("code.description")} />;
}
