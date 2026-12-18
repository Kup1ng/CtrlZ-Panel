"use client";

import {useAnalyticsStatus} from "@ctrlz/api-client/hooks/analytics.ts";
import {useEndpoints, type Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Input, Label, TextField, FieldError, Description} from "@heroui/react";
import {Segment} from "@heroui-pro/react";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {ClientPicker} from "../../setup/ClientPicker.tsx";
import {Tech} from "../../data/Tech.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {cleanName} from "../../forms/invisible.ts";
import {FormError} from "../../forms/FormError.tsx";
import {NO_MANAGER} from "../../forms/noAutofill.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {useApiForm} from "../../forms/useApiForm.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {MaintenanceNotice} from "../MaintenanceNotice.tsx";
import {DomainTestOutput} from "./DomainTestOutput.tsx";
import {EndpointPicker} from "./EndpointPicker.tsx";
import {useDomainTestRun} from "./useDomainTestRun.ts";

// /analytics/domain-test (spec p5 10.3, T-303 to T-305). A centred form (domain, Endpoint with search, client, A or AAAA), then one output
// region that is always the same place on the page: nothing yet, waiting, one of the ended-with-an-error states, or the result card.
//
// The run (the POST, the poll every 300 ms, the 3 s and 12 s clocks) is `useDomainTestRun`, shared with the Activity Log's "Test now", and what it shows is
// `DomainTestOutput`. What the page shows of a run is the run as it was sent, never what the fields hold now, so editing the domain after a test
// does not change a result that is on the page.

const PLACEHOLDER = "example.org";

export function DomainTestScreen() {
  const t = useTranslations("analytics");
  const shell = useTranslations("shell");
  const e = useTranslations("errors");

  const all = useEndpoints({sort: "name"});
  // The admin's maintenance banner (p7-admin-ops 8.3). The status route is Postgres alone, so it answers when the test itself cannot.
  const status = useAnalyticsStatus();
  const [chosen, setChosen] = useState<Endpoint | null>(null);
  const [domain, setDomain] = useState("");
  const [client, setClient] = useState("");
  const [qtype, setQtype] = useState<"A" | "AAAA">("A");
  const form = useApiForm();
  const {run, test, waiting, slow, start, isStarting} = useDomainTestRun();
  const busy = useRef(false);

  // A tenant with one Endpoint has nothing to choose, so it is chosen. The list is the unfiltered first page, so "one" means the only one.
  const only = all.endpoints.length === 1 && !all.hasNextPage ? all.endpoints[0]! : null;
  const endpoint = chosen ?? only;

  async function submit() {
    if (busy.current || form.blocked || waiting) return;
    // The schema refuses any control or format character in a domain, and a name pasted from a chat often carries a direction mark.
    const name = cleanName(domain);
    if (name === "") return form.setFieldError("domain", e("fields.required"));
    if (!endpoint) return form.setFieldError("endpoint", e("fields.required"));
    busy.current = true;
    form.clear();
    try {
      await start({endpoint, domain: name, qtype, client});
    } catch (error) {
      // The API names a refused field by its JSON pointer (`/domain`), and the form's fields have no slash.
      form.fail(error, {rename: {"/domain": "domain", "/endpoint_id": "endpoint"}});
    } finally {
      busy.current = false;
    }
  }

  const header = <PageHeader icon="domainTest" title={shell("nav.domainTest")} subtitle={shell("pages.domainTest.subtitle")} helpKey="domainTest" />;
  if (!all.isPending && !all.isError && all.endpoints.length === 0 && !chosen) {
    return (
      <div data-screen="domain-test">
        {header}
        <MaintenanceNotice notice={status.data?.maintenance} testId="test-admin-maintenance" />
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
        <MaintenanceNotice notice={status.data?.maintenance} testId="test-admin-maintenance" />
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
          {run === null && !isStarting ? <p className="text-muted px-1 text-sm">{t("domainTest.idle")}</p> : null}
          {run !== null || isStarting ? <DomainTestOutput run={run} test={test} waiting={waiting} slow={slow} /> : null}
        </div>
      </div>
    </div>
  );
}
