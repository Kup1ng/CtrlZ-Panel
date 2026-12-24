"use client";

import type {AnalyticsLogRow} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {endpointDetailQuery} from "@ctrlz/api-client/hooks/endpoints.ts";
import {Alert, Button} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useId, useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {locationTrouble, shownAction} from "../domaintest/domainTestModel.ts";
import {DomainTestOutput} from "../domaintest/DomainTestOutput.tsx";
import {useDomainTestRun} from "../domaintest/useDomainTestRun.ts";
import {actionOf, isTestableType, type RowAction} from "./logModel.ts";

// More Info's "Test now" (spec p5-analytics 8.7 and 10): it runs Domain Test on the row's name, type and Endpoint, through the same run and the
// same output as the Domain Test page (`useDomainTestRun`, `DomainTestOutput`), and shows today's decision beside the one that was logged, with
// the two versions named. The row's client is not sent: the spec tests the name on the Endpoint itself.
//
// A row that is not A or AAAA is disabled for good with the words of `test_types`, and so is a row whose Endpoint is gone, since the test needs
// an Endpoint to run on. The Endpoint is read when the button is pressed, because the test needs its profiles to word the reason.

// `down`: today's answer is a Redirect whose location is down, which is not the working Redirect its action reads as.
function Side({title, action, down = false, stage, configSeq, catalogVersion, testId}: {title: string; action: RowAction; down?: boolean; stage: string; configSeq: number; catalogVersion: number; testId: string}) {
  const t = useTranslations("analytics");
  return (
    <section className="bg-surface-secondary flex min-w-0 flex-col gap-1.5 rounded-(--radius-box) p-3" aria-label={title} data-testid={testId}>
      <h3 className="text-muted text-xs font-medium">{title}</h3>
      <p className="text-sm font-medium">
        {down ? t("domainTest.result.down.title") : t(`log.action.${action}`)}
        {/* A cut was decided by no stage of a profile: the node records it under Default, which would read as the profile's doing. */}
        {action === "cut" ? null : (
          <>
            {" "}
            <span className="text-muted font-normal">·</span> {t(`log.stage.${(stage || "none") as "rule"}`)}
          </>
        )}
      </p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
        <dt className="text-muted">{t("log.info.configSeq")}</dt>
        <dd>
          <Tech>{configSeq}</Tech>
        </dd>
        <dt className="text-muted">{t("log.info.catalogVersion")}</dt>
        <dd>
          <Tech>{catalogVersion}</Tech>
        </dd>
      </dl>
    </section>
  );
}

export function TestNowButton({row}: {row: AnalyticsLogRow}) {
  const t = useTranslations("analytics");
  const errorText = useErrorText();
  const queryClient = useQueryClient();
  const reasonId = useId();
  const runner = useDomainTestRun();
  const [reading, setReading] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const busy = useRef(false);

  const testable = isTestableType(row.qtype);
  const gone = row.endpoint_deleted === true || !row.endpoint_id;
  const disabled = !testable || gone;
  const pending = reading || runner.isStarting || runner.waiting;
  const reason = !testable ? t("test_types") : gone ? t("log.info.testNowGone") : t("log.info.testNowHint");

  async function run() {
    if (busy.current || disabled) return;
    busy.current = true;
    setReading(true);
    setProblem(null);
    try {
      const endpoint = await queryClient.fetchQuery(endpointDetailQuery(row.endpoint_id));
      await runner.start({endpoint, domain: row.qname, qtype: row.qtype === 28 ? "AAAA" : "A"});
    } catch (error) {
      setProblem(errorText(error));
    } finally {
      busy.current = false;
      setReading(false);
    }
  }

  // While a new run is starting (waiting includes the POST) the old run's answer must not stay beside the wait card.
  const result = !runner.waiting && runner.test.data?.state === "done" ? runner.test.data.result : undefined;
  const changed = result !== undefined && (shownAction(result) !== actionOf(row) || result.stage !== (row.decision_stage || "none"));

  return (
    <div className="flex flex-col gap-3" data-testid="test-now">
      <div className="flex flex-col items-start gap-1">
        <Button size="sm" variant="secondary" isDisabled={disabled} isPending={pending} aria-describedby={reasonId} onPress={() => void run()} data-testid="test-now-button">
          {pending ? t("domainTest.form.running") : t("log.info.testNow")}
        </Button>
        <span id={reasonId} className="text-muted text-xs" data-testid="test-now-reason">
          {reason}
        </span>
      </div>
      {problem ? (
        <Alert status="danger" data-testid="test-now-problem">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{problem}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {runner.run ? (
        <div className="flex flex-col gap-3" aria-live="polite" data-testid="test-now-output">
          {result ? (
            <>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" data-testid="test-now-compare">
                <Side testId="test-now-then" title={t("log.info.testNowThen")} action={actionOf(row)} stage={row.decision_stage} configSeq={row.config_seq} catalogVersion={row.catalog_version} />
                <Side testId="test-now-now" title={t("log.info.testNowNow")} action={shownAction(result)} down={locationTrouble(result) === "down"} stage={result.stage} configSeq={result.config_seq} catalogVersion={result.catalog_version} />
              </div>
              {changed ? (
                <p className="text-sm font-medium" role="status" data-testid="test-now-changed">
                  {t("log.info.testNowChanged")}
                </p>
              ) : null}
            </>
          ) : null}
          <DomainTestOutput run={runner.run} test={runner.test} waiting={runner.waiting} slow={runner.slow} actions={false} />
        </div>
      ) : null}
    </div>
  );
}
