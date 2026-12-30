"use client";

import {proxySettingsQueryOptions, useProxySettings, useSaveProxySettings, type ProxySettings} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {Button, Description, FieldError, Input, Label, Radio, RadioGroup, Skeleton, TextField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {SectionError} from "../../feedback/SectionError.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {NodeCard} from "../nodes/NodeCard.tsx";
import {keepFocus, keepRetry} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {normalizeProbe, probeFormProblem, WIDTHS, type Width} from "./xrayParts.ts";

// p4b-proxy 13.1 and 14.1, "Settings": `PUT /settings/proxy`. The grant width and the one or two addresses the agent probes an exit with.
// Admin-fresh, and one draft of a server value, so a setting another admin changed meanwhile is a conflict and not a silent overwrite.

type Draft = {width: Width; first: string; second: string};

const draftOf = (p: ProxySettings): Draft => ({width: p.grant_width, first: p.probe_urls[0] ?? "", second: p.probe_urls[1] ?? ""});
const bodyOf = (d: Draft): ProxySettings => ({grant_width: d.width, probe_urls: [d.first, d.second].map(normalizeProbe).filter((u) => u !== "")});
const sameDraft = (a: Draft, b: Draft) => JSON.stringify(bodyOf(a)) === JSON.stringify(bodyOf(b));

export function ProxySettingsCard() {
  const query = useProxySettings();
  const t = useTranslations("nodes");
  if (query.isPending) return <Skeleton className="h-64 w-full rounded-(--radius-box)" role="status" aria-busy="true" aria-label={t("xray.locations.loading")} />;
  if (!query.data) return <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} />;
  // Keyed by the stored value, so a change another admin made while this form is open restarts it from the new value (the draft hook keeps typed edits).
  return <ProxyForm settings={query.data} />;
}

function ProxyForm({settings}: {settings: ProxySettings}) {
  const t = useTranslations("nodes");
  const a = useTranslations("admin");
  const save = useSaveProxySettings();
  const {write, pending} = useCheckedWrite();
  const form = useAdminForm();
  // A plain draft: the server value is read again just before the write (`write` with a guard), so another admin's change stops this one with a
  // notice and the form then holds both, the stored value and this admin's typing, for the next press.
  const [draft, setDraft] = useState<Draft>(draftOf(settings));
  const dirty = !sameDraft(draft, draftOf(settings));
  const edit = (patch: Partial<Draft>) => setDraft((d) => ({...d, ...patch}));
  const reset = () => setDraft(draftOf(settings));
  const busy = useRef(false);

  async function submit() {
    if (busy.current || form.blocked || !dirty) return;
    form.clear();
    const problem = probeFormProblem(draft.first, draft.second);
    if (problem) return form.setFieldError(problem === "second-same" || problem === "second-invalid" ? "second" : "probe_urls", t(problem === "second-same" ? "xray.proxy.probeRepeated" : "xray.proxy.probeInvalid"));
    busy.current = true;
    try {
      const body = bodyOf(draft);
      // The setting is read again just before the write (and again after a fresh code): another admin's change stops this one.
      const written = await write({options: proxySettingsQueryOptions(), pick: draftOf, seen: draftOf(settings), same: sameDraft}, () => save.mutateAsync(body));
      if (!written) return;
      toast.success(t("xray.proxy.saved"));
    } catch (error) {
      if (!isHandledError(error)) form.fail(error);
    } finally {
      busy.current = false;
    }
  }

  return (
    <NodeCard title={t("xray.proxy.title")} description={t("xray.proxy.description")} testId="proxy-settings">
      <AuthForm form={form} onSubmit={() => void submit()}>
        <RadioGroup name="grant_width" value={draft.width} isDisabled={pending} onChange={(width) => edit({width: width as Width})}>
          <Label>{t("xray.proxy.width")}</Label>
          {WIDTHS.map((w) => (
            <Radio key={w} value={w}>
              <Radio.Control>
                <Radio.Indicator />
              </Radio.Control>
              <Radio.Content>
                <Label>{t(`xray.proxy.widths.${w}`)}</Label>
                <Description>{t(`xray.proxy.widthHints.${w}`)}</Description>
              </Radio.Content>
            </Radio>
          ))}
        </RadioGroup>
        <fieldset className="flex flex-col gap-3">
          <legend className="text-sm font-medium">{t("xray.proxy.probes")}</legend>
          <p className="text-muted text-xs">{t("xray.proxy.probesHint")}</p>
          <TextField name="probe_urls" variant="secondary" fullWidth autoComplete="off" isDisabled={pending} isInvalid={form.fieldMessage("probe_urls") !== undefined} value={draft.first} onChange={(first) => { edit({first}); form.clearField("probe_urls"); }}>
            <Label>{t("xray.proxy.probe1")}</Label>
            <Input dir="ltr" maxLength={255} className="text-start" inputMode="url" />
            <FieldError>{form.fieldMessage("probe_urls")}</FieldError>
          </TextField>
          <TextField name="second" variant="secondary" fullWidth autoComplete="off" isDisabled={pending} isInvalid={form.fieldMessage("second") !== undefined} value={draft.second} onChange={(second) => { edit({second}); form.clearField("second"); }}>
            <Label>{t("xray.proxy.probe2")}</Label>
            <Input dir="ltr" maxLength={255} className="text-start" inputMode="url" />
            <FieldError>{form.fieldMessage("second")}</FieldError>
          </TextField>
        </fieldset>
        <FormError error={form.formError} onRetry={() => keepFocus(() => submit())} />
        <OfflineNotice />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="tertiary" isDisabled={!dirty || pending} onPress={() => { form.clear(); reset(); }}>
            {a("settings.discard")}
          </Button>
          <PrimaryButton type="submit" isPending={pending} isDisabled={!dirty || form.retryIn > 0}>
            {form.retryIn > 0 ? a("settings.retryIn", {seconds: form.retryIn}) : t("xray.proxy.submit")}
          </PrimaryButton>
        </div>
      </AuthForm>
    </NodeCard>
  );
}
