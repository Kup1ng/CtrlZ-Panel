"use client";

import {useCreateDomainTest, useDomainTest, domainTestEnded, type DomainTest} from "@ctrlz/api-client/hooks/domainTests.ts";
import {useEndpoints, type Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import {useProfile} from "@ctrlz/api-client/hooks/profiles.ts";
import {useFolders} from "@ctrlz/api-client/hooks/rules.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Alert, Input, Label, Skeleton, TextField, FieldError, Description} from "@heroui/react";
import {Segment} from "@heroui-pro/react";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {ClientPicker} from "../../setup/ClientPicker.tsx";
import {Tech} from "../../data/Tech.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError} from "../../forms/FormError.tsx";
import {NO_MANAGER} from "../../forms/noAutofill.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {useApiForm} from "../../forms/useApiForm.ts";
import {RuleDialog} from "../../profiles/rules/RuleDialog.tsx";
import {clearRuleDraftDomain, setRuleDraftDomain} from "../../profiles/rules/ruleDraft.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {ReportDialog, type ReportContext} from "../ReportDialog.tsx";
import {DomainTestResultCard} from "./DomainTestResultCard.tsx";
import {profileOfSlot, reportContext, reportKind} from "./domainTestModel.ts";
import {EndpointPicker} from "./EndpointPicker.tsx";

// /analytics/domain-test (spec p5 10.3, T-303 to T-305). A centred form (domain, Endpoint with search, client, A or AAAA), then one output
// region that is always the same place on the page: nothing yet, waiting, one of the ended-with-an-error states, or the result card.
//
// The page polls `GET /domain-tests/{id}` every 300 ms (the hook) and gives up at 12 s with its own `stopped` state. What it shows of a
// run is the run as it was sent (`Run`), never what the fields hold now, so editing the domain after a test does not change a result that
// is on the page.

const PLACEHOLDER = "example.org";
const SLOW_MS = 3_000;
const GIVE_UP_MS = 12_000;

type Run = {id: string; domain: string; qtype: "A" | "AAAA"; endpoint: Endpoint; slow: boolean; stopped: boolean};

export function DomainTestScreen() {
  const t = useTranslations("analytics");
  const shell = useTranslations("shell");
  const e = useTranslations("errors");

  const all = useEndpoints({sort: "name"});
  const [chosen, setChosen] = useState<Endpoint | null>(null);
  const [domain, setDomain] = useState("");
  const [client, setClient] = useState("");
  const [qtype, setQtype] = useState<"A" | "AAAA">("A");
  const [run, setRun] = useState<Run | null>(null);
  const form = useApiForm();
  const create = useCreateDomainTest();
  const busy = useRef(false);

  // A tenant with one Endpoint has nothing to choose, so it is chosen. The list is the unfiltered first page, so "one" means the only one.
  const only = all.endpoints.length === 1 && !all.hasNextPage ? all.endpoints[0]! : null;
  const endpoint = chosen ?? only;

  // Polling ends with the page giving up, not only with the test: the hook cannot know the time the run began.
  const test = useDomainTest(run && !run.stopped ? run.id : undefined);
  const ended = domainTestEnded(test.data);
  const waiting = create.isPending || (run !== null && !ended && !run.stopped && !(test.isError && !test.data));
  const runId = run?.id;

  // The two clocks of a run: after 3 s "taking longer than usual", at 12 s the page stops waiting (the API ends a test by 10 s on its own).
  useEffect(() => {
    if (!runId) return;
    const slow = setTimeout(() => setRun((r) => (r && r.id === runId ? {...r, slow: true} : r)), SLOW_MS);
    const stop = setTimeout(() => setRun((r) => (r && r.id === runId ? {...r, stopped: true} : r)), GIVE_UP_MS);
    return () => {
      clearTimeout(slow);
      clearTimeout(stop);
    };
  }, [runId]);

  async function submit() {
    if (busy.current || form.blocked || waiting) return;
    const name = domain.trim();
    if (name === "") return form.setFieldError("domain", e("fields.required"));
    if (!endpoint) return form.setFieldError("endpoint", e("fields.required"));
    busy.current = true;
    form.clear();
    try {
      const created = await create.mutateAsync({endpoint_id: endpoint.id, domain: name, qtype, ...(client === "" ? {} : {client})});
      setRun({id: created.id, domain: name, qtype, endpoint, slow: false, stopped: false});
    } catch (error) {
      form.fail(error);
    } finally {
      busy.current = false;
    }
  }

  const header = <PageHeader icon="domainTest" title={shell("nav.domainTest")} subtitle={shell("pages.domainTest.subtitle")} helpKey="domainTest" />;
  if (!all.isPending && !all.isError && all.endpoints.length === 0 && !chosen) {
    return (
      <div data-screen="domain-test">
        {header}
        <SectionEmpty
          icon="endpoints"
          title={t("domainTest.noEndpoints.title")}
          description={t("domainTest.noEndpoints.text")}
          action={
            <Link href="/endpoints" className="text-foreground font-medium underline underline-offset-4">
              {t("domainTest.noEndpoints.action")}
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div data-screen="domain-test">
      {header}
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-4 pb-8">
        <section aria-label={t("domainTest.form.label")} className="bg-surface flex flex-col gap-4 rounded-(--radius-box) p-4 shadow-surface sm:p-5">
          {all.isError && !all.data ? (
            <SectionError error={all.error} onRetry={() => void all.refetch()} />
          ) : (
            <AuthForm form={form} onSubmit={() => void submit()}>
              <TextField
                fullWidth
                name="domain"
                value={domain}
                isInvalid={form.fieldMessage("domain") !== undefined}
                onChange={(value) => form.bind("domain", setDomain).onChange(value)}
              >
                <Label>{t("domainTest.form.domain")}</Label>
                <Input
                  variant="secondary"
                  dir="ltr"
                  inputMode="url"
                  autoCapitalize="none"
                  autoCorrect="off"
                  autoComplete="off"
                  spellCheck={false}
                  enterKeyHint="go"
                  maxLength={300}
                  placeholder={PLACEHOLDER}
                  className="text-start"
                  data-testid="domain-test-domain"
                  {...NO_MANAGER}
                />
                <Description>{t("domainTest.form.domainHint")}</Description>
                <FieldError>{form.fieldMessage("domain")}</FieldError>
              </TextField>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <EndpointPicker
                  value={endpoint}
                  error={form.fieldMessage("endpoint")}
                  onChange={(picked) => {
                    form.clearField("endpoint");
                    // A client belongs to one Endpoint.
                    if (picked.id !== endpoint?.id) setClient("");
                    setChosen(picked);
                  }}
                />
                <ClientPicker endpointId={endpoint?.id ?? ""} value={client} onChange={setClient} label={t("domainTest.form.client")} isDisabled={!endpoint} />
              </div>

              <div className="flex flex-col gap-1.5">
                <span id="dt-type-label" className="text-sm font-medium">
                  {t("domainTest.form.type")}
                </span>
                <Segment aria-labelledby="dt-type-label" selectedKey={qtype} onSelectionChange={(key) => setQtype(key === "AAAA" ? "AAAA" : "A")} className="self-start">
                  <Segment.Item id="A">
                    <Tech>A</Tech>
                  </Segment.Item>
                  <Segment.Item id="AAAA">
                    <Tech>AAAA</Tech>
                  </Segment.Item>
                </Segment>
                <p className="text-muted text-xs">{t("test_types")}</p>
              </div>

              <FormError error={form.formError} form={form} onRetry={() => void submit()} />
              <div className="sm:ms-auto sm:w-48">
                {/* Not SubmitButton: it tells the shell a call is running, which locks the language switch, and a test may wait 12 s. */}
                <PrimaryButton type="submit" fullWidth isPending={waiting} isDisabled={form.blocked}>
                  {waiting ? t("domainTest.form.running") : t("domainTest.form.run")}
                </PrimaryButton>
              </div>
            </AuthForm>
          )}
        </section>

        <div aria-live="polite" data-testid="domain-test-output">
          {run === null && !create.isPending ? <p className="text-muted px-1 text-sm">{t("domainTest.idle")}</p> : null}
          {run !== null || create.isPending ? <Output run={run} test={test} waiting={waiting} /> : null}
        </div>
      </div>
    </div>
  );
}

function Output({run, test, waiting}: {run: Run | null; test: ReturnType<typeof useDomainTest>; waiting: boolean}) {
  const t = useTranslations("analytics");
  const data = test.data;

  if (!run || waiting) {
    return (
      <div className="bg-surface flex flex-col gap-3 rounded-(--radius-box) p-4 shadow-surface sm:p-5" role="status" data-testid="domain-test-wait">
        <div className="flex flex-col gap-0.5">
          <p className="text-sm font-semibold">{t("domainTest.wait.title")}</p>
          <p className="text-muted text-sm">{run?.slow ? t("domainTest.wait.slow") : t("domainTest.wait.text")}</p>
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
  return <Done run={run} test={data} />;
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

function Done({run, test}: {run: Run; test: DomainTest}) {
  const t = useTranslations("analytics");
  const result = test.result!;
  const profileId = profileOfSlot(run.endpoint, result.slot);
  const profile = useProfile(profileId);
  const folders = useFolders(profileId);
  const [bypassOpen, setBypassOpen] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const kind = reportKind(result.action);
  const profileName = profile.data?.name;

  // The rule dialog starts from a domain that waits for one opening (the same hand-over Choose Service uses), and from Bypass. It needs the
  // profile's name and folders, so the button appears when both have arrived.
  const canBypass = result.action === "block" && profile.data !== undefined && folders.data !== undefined;
  const context: ReportContext = reportContext({domain: run.domain, endpointId: run.endpoint.id, profileId, result});

  return (
    <>
      <DomainTestResultCard
        domain={run.domain}
        qtype={run.qtype}
        result={result}
        profileName={profileName}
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
            {label: t("report.fact.result"), value: `${t(`domainTest.result.action.${result.action}`)} · ${t(`domainTest.result.stage.${result.stage}`)}`},
          ]}
        />
      ) : null}
    </>
  );
}
