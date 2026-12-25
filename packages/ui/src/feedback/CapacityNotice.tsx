"use client";

import {Alert} from "@heroui/react";
import {capOf, exceededCap, isPlanCap, useLimits} from "@ctrlz/api-client/hooks/limits.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {useTranslations} from "next-intl";

// Spec p2 3.4 and p3 3.5. A write over a limit is 422 `validation_failed` with the field `<limit>` coded `exceeded`, and nothing is
// written. The answer names the limit, not its number, so this notice names what was reached ("the limit of profiles") and, when
// `GET /account/limits` has the figure, how many ("5"). It is a warning, with an icon and words, in the place where the write was
// asked; the form's own error line is not used for it, because nothing in the form is wrong.
//
// For one of the twelve limits of the plan it also links to "Plan and usage" in Account (p7-admin-ops 7.4), where the figure, what is used and whether the admin set it
// for this account are shown. The link is an ordinary link and not a button: it leaves the page, and a dialog that held the form goes with it.
//
// It renders nothing for an error that is not a limit, so a screen can put it beside `FormError` and let each take what is theirs.

export function CapacityNotice({error, className}: {error: unknown; className?: string}) {
  const t = useTranslations("errors");
  const format = useAppFormat();
  const cap = exceededCap(error);
  const limits = useLimits({enabled: cap !== null});
  if (!cap) return null;
  const limit = capOf(limits.data, cap.name);
  const what = t(`limits.names.${cap.name}`);
  return (
    <Alert status="warning" className={className}>
      <Alert.Indicator />
      <Alert.Content className="min-w-0">
        <Alert.Title>{limit === undefined ? t("limits.notice", {what}) : t("limits.noticeCap", {what, limit: format.number(limit)})}</Alert.Title>
        {isPlanCap(cap.name) ? (
          <Alert.Description>
            <Link href="/preferences/account#plan" className="underline underline-offset-2" data-testid="capacity-plan-link">
              {t("limits.seePlan")}
            </Link>
          </Alert.Description>
        ) : null}
      </Alert.Content>
    </Alert>
  );
}
