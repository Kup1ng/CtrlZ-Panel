"use client";

import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";

import {isTestableType} from "./logModel.ts";

// SEAM, package C6 (Domain Test, spec p5-analytics 8.7 and 10). More Info's "Test now" runs 10 on the same name, type and Endpoint and shows
// today's trace beside the row's decision. The tests are C6's routes and result card, which this branch does not have, so the control is built as
// the spec says and stays disabled with its reason. The integration replaces the body of this one component: `row` has the name, the type and the
// Endpoint (`row.endpoint_id`), and the dialog gives it room under the facts.
//
// On a row that is not A or AAAA the control is disabled for good, with the words of `test_types` (8.6).

export function TestNowButton({row}: {row: AnalyticsLogRow}) {
  const t = useTranslations("analytics");
  const testable = isTestableType(row.qtype);
  const reason = testable ? t("log.info.testNowLater") : t("test_types");
  return (
    <div className="flex flex-col items-start gap-1" data-testid="test-now">
      <Button size="sm" variant="secondary" isDisabled aria-describedby="test-now-reason">
        {t("log.info.testNow")}
      </Button>
      <span id="test-now-reason" className="text-muted text-xs">
        {reason}
      </span>
    </div>
  );
}
