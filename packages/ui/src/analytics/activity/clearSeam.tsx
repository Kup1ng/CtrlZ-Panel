"use client";

import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";

// SEAM, package C3 (Clear, spec p5-analytics 7.2 and 8.7). The Activity Log's Clear opens C3's `ClearAnalyticsDialog` (the Account page's one dialog,
// which takes an `endpoint` prop) with the Endpoint the page's filter names, or with none for the whole account. Those routes and that dialog are
// C3's and are not in this branch, so the control is built where the spec puts it and stays disabled with its reason. The integration replaces the
// body of this one component with the dialog: `endpointId` is the one Endpoint the filter holds, when it holds exactly one.

export function ClearLogButton({endpointId}: {endpointId?: string}) {
  const t = useTranslations("analytics");
  return (
    <span className="inline-flex items-center" title={t("log.clear.later")} data-testid="log-clear" data-endpoint={endpointId}>
      <Button size="sm" variant="tertiary" isDisabled aria-describedby="log-clear-reason">
        {t("log.clear.button")}
      </Button>
      <span id="log-clear-reason" className="sr-only">
        {t("log.clear.later")}
      </span>
    </span>
  );
}
