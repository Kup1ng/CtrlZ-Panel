"use client";

import {domainTestEnded, type DomainTest, type useDomainTest} from "@ctrlz/api-client/hooks/domainTests.ts";
import {useProfileOptions} from "@ctrlz/api-client/hooks/options.ts";
import {useProfile, useProfileLocations} from "@ctrlz/api-client/hooks/profiles.ts";
import {useFolders} from "@ctrlz/api-client/hooks/rules.ts";
import {Alert, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useTargetName} from "../../destinations/DestinationsDialog.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {RuleDialog} from "../../profiles/rules/RuleDialog.tsx";
import {clearRuleDraftDomain, setRuleDraftDomain} from "../../profiles/rules/ruleDraft.ts";
import {ReportDialog, type ReportContext} from "../ReportDialog.tsx";
import {DomainTestResultCard} from "./DomainTestResultCard.tsx";
import {blockHasAddress, profileOfSlot, reportContext, reportKind, shownAction, showsBlockPage} from "./domainTestModel.ts";
import type {DomainTestRun} from "./useDomainTestRun.ts";

// What one Domain Test run shows (spec p5 10.3): the waiting card, one alert for each way a test ends without an answer, or the result card with
// its Create Bypass rule and Report buttons. The Domain Test page and the Activity Log's More Info both show a run through this component, so a
// state is worded once. `actions` is off in More Info, which is a read of one row: a rule or a report starts from the page's own controls.

export function DomainTestOutput({run, test, waiting, slow, actions = true}: {run: DomainTestRun | null; test: ReturnType<typeof useDomainTest>; waiting: boolean; slow: boolean; actions?: boolean}) {
  const t = useTranslations("analytics");
  const data = test.data;

  if (!run || waiting) {
    return (
      <div className="bg-surface flex flex-col gap-3 rounded-(--radius-box) p-4 shadow-surface sm:p-5" role="status" data-testid="domain-test-wait">
        <div className="flex flex-col gap-0.5">
          <p className="text-sm font-semibold">{t("domainTest.wait.title")}</p>
          <p className="text-muted text-sm">{slow ? t("domainTest.wait.slow") : t("domainTest.wait.text")}</p>
        </div>
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
        <Skeleton className="h-10 w-full" />
      </div>
    );
  }
  if (test.isError && !data) return <SectionError error={test.error} onRetry={() => void test.refetch()} />;
  if (!data || !domainTestEnded(data)) return <Stopped />;
  if (data.state === "failed" || !data.result) return <Failed error={data.error} />;
  return <Done run={run} test={data} actions={actions} />;
}

function Stopped() {
  const t = useTranslations("analytics");
  return (
    <Alert status="warning" data-testid="domain-test-error" data-error="stopped">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{t("domainTest.error.stopped.title")}</Alert.Title>
        <Alert.Description>{t("domainTest.error.stopped.text")}</Alert.Description>
      </Alert.Content>
    </Alert>
  );
}

function Failed({error}: {error: DomainTest["error"]}) {
  const t = useTranslations("analytics");
  // A failed test always names its reason (the API sets `error` with `failed`); a row that does not is read as no answer.
  const code = error ?? "timeout";
  return (
    <Alert status={code === "hard_disabled" ? "danger" : "warning"} data-testid="domain-test-error" data-error={code}>
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{t(`domainTest.error.${code}.title`)}</Alert.Title>
        <Alert.Description>{t(`domainTest.error.${code}.text`)}</Alert.Description>
      </Alert.Content>
    </Alert>
  );
}

function Done({run, test, actions}: {run: DomainTestRun; test: DomainTest; actions: boolean}) {
  const t = useTranslations("analytics");
  const result = test.result!;
  const profileId = profileOfSlot(run.endpoint, result.slot);
  const profile = useProfile(profileId);
  // The folders are read for the rule dialog only, so a read-only card does not ask for them.
  const folders = useFolders(actions ? profileId : undefined);
  const [bypassOpen, setBypassOpen] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const kind = actions ? reportKind(shownAction(result)) : null;
  const profileName = profile.data?.name;
  // A result names its location by the node's number; the profile's set is where that number has a place.
  const locations = useProfileLocations(result.location > 0 ? profileId : undefined);
  const targetName = useTargetName();
  // A block that answers with an address may be our page; the Endpoint's profiles say whether the address is one the user wrote instead.
  const blocked = blockHasAddress(result);
  const second = run.endpoint.profile2_id;
  const firstOptions = useProfileOptions(blocked ? run.endpoint.profile_id : undefined);
  const secondOptions = useProfileOptions(blocked ? second : undefined);
  const blockPage = showsBlockPage(result, second === undefined ? [firstOptions.data] : [firstOptions.data, secondOptions.data]);
  const place = result.location > 0 ? locations.data?.locations.find((l) => l.wire_id === result.location) : undefined;
  const locationName = place ? targetName({kind: "location", location: place}) : undefined;

  // The rule dialog starts from a domain that waits for one opening (the same hand-over Choose Service uses), and from Bypass. It needs the
  // profile's name and folders, so the button appears when both have arrived.
  const canBypass = actions && result.action === "block" && profile.data !== undefined && folders.data !== undefined;
  const context: ReportContext = reportContext({domain: run.domain, endpointId: run.endpoint.id, profileId, result});

  return (
    <>
      <DomainTestResultCard
        domain={run.domain}
        qtype={run.qtype}
        result={result}
        profileName={profileName}
        locationName={locationName}
        blockPage={blockPage}
        hasSecondProfile={run.endpoint.profile2_id !== undefined}
        onCreateBypass={
          canBypass
            ? () => {
                setRuleDraftDomain(run.domain);
                setBypassOpen(true);
              }
            : undefined
        }
        onReport={kind ? () => setReportOpen(true) : undefined}
      />
      {canBypass ? (
        <RuleDialog
          isOpen={bypassOpen}
          onClose={() => {
            clearRuleDraftDomain();
            setBypassOpen(false);
          }}
          profileId={profileId}
          profileName={profile.data!.name}
          rule={null}
          folders={folders.data!}
          defaultAction="bypass"
        />
      ) : null}
      {kind ? (
        <ReportDialog
          isOpen={reportOpen}
          onClose={() => setReportOpen(false)}
          kind={kind}
          context={context}
          facts={[
            {label: t("report.fact.domain"), value: <Tech className="break-all">{run.domain}</Tech>},
            {label: t("report.fact.endpoint"), value: run.endpoint.name},
            ...(profileName ? [{label: t("report.fact.profile"), value: profileName}] : []),
            {label: t("report.fact.result"), value: `${t(`domainTest.result.action.${shownAction(result)}`)} · ${t(`domainTest.result.stage.${result.stage}`)}`},
          ]}
        />
      ) : null}
    </>
  );
}
