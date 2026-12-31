"use client";

import {NODE_LIMIT, useCreateEnrollment, useEnrollments, useNodes} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Alert, Button, Switch} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useId, useRef, useState} from "react";

import {answerMayBeLost} from "../../account/accountApi.ts";
import {Tech} from "../../data/Tech.tsx";
import {useLeaveGuard} from "../../dialog/useLeaveGuard.ts";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {nodeKeys} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {OneTimeResult} from "../shared/OneTimeResult.tsx";
import {keepFocus} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {IpField} from "./IpField.tsx";
import {ReplacementSteps} from "./ReplacementOrder.tsx";
import {NodeCard} from "./NodeCard.tsx";
import {knownAddresses, looksLikeIp} from "./nodeParts.ts";

// p4-nodes 4.2 step 1, T-340. The admin gives the one address the new host calls from, which port 9443 of the panel opens for (4.2a,
// required), and the four addresses of the node, and gets the install command once. The command carries the token, so it is shown in a state-only dialog, kept in no query, no key,
// no URL and no storage, and the mutation is reset as soon as the answer is in the dialog's state (FE 9, 10). It starts with a space on
// purpose, so the dialog says to copy it whole. The advertised addresses follow the bind addresses until the admin says the host is behind 1:1 NAT.
// D82 (SC 5.2b): a third pair, the FREE_IP, both or neither. A node with no pair serves no free DNS, and the install command carries the pair when it is set.

const FIELDS = ["dns_bind_ip", "dns_advertised_ip", "proxy_bind_ip", "proxy_advertised_ip"] as const;
const FREE_FIELDS = ["free_bind_ip", "free_advertised_ip"] as const;
type Field = (typeof FIELDS)[number] | (typeof FREE_FIELDS)[number];
const EMPTY: Record<Field | "bound_ip", string> = {bound_ip: "", dns_bind_ip: "", dns_advertised_ip: "", proxy_bind_ip: "", proxy_advertised_ip: "", free_bind_ip: "", free_advertised_ip: ""};

type Result = {command: string; expiresAt: string};
const SUBMIT_ID = "enrol-submit";

export function EnrolForm() {
  const t = useTranslations("nodes");
  const a = useTranslations("admin");
  const format = useAppFormat();
  const create = useCreateEnrollment();
  const queryClient = useQueryClient();
  const {send, pending: writing} = useCheckedWrite();
  const form = useAdminForm();
  const nodes = useNodes();
  const enrolments = useEnrollments();
  const knownLabel = useId();
  const [values, setValues] = useState<Record<Field | "bound_ip", string>>(EMPTY);
  const [same, setSame] = useState(true);
  const [result, setResult] = useState<Result | null>(null);
  const [lost, setLost] = useState(false);
  const busy = useRef(false);
  const [pending, setPending] = useState(false);
  // The answer carries a command that cannot be shown again: leaving while the call runs would drop it.
  useLeaveGuard(pending);

  const known = nodes.data?.pages.flatMap((p) => p.items) ?? [];
  const full = known.length >= NODE_LIMIT && !nodes.hasNextPage;
  // For a host that is enrolled again: the addresses the page already has for each node, so they are not typed from memory.
  const addresses = knownAddresses(known, enrolments.data?.pages.flatMap((p) => p.items) ?? []);
  const set = (field: keyof typeof values, value: string) => {
    setValues((current) => ({...current, [field]: value}));
    form.clearField(field);
  };
  const fieldLabel = (field: Field) =>
    field === "dns_bind_ip"
      ? t("enrol.form.dnsBind")
      : field === "dns_advertised_ip"
        ? t("enrol.form.dnsAdvertised")
        : field === "proxy_bind_ip"
          ? t("enrol.form.proxyBind")
          : field === "proxy_advertised_ip"
            ? t("enrol.form.proxyAdvertised")
            : field === "free_bind_ip"
              ? t("enrol.form.freeBind")
              : t("enrol.form.freeAdvertised");
  const advertised = (field: "dns_advertised_ip" | "proxy_advertised_ip" | "free_advertised_ip") =>
    same ? values[field === "dns_advertised_ip" ? "dns_bind_ip" : field === "proxy_advertised_ip" ? "proxy_bind_ip" : "free_bind_ip"] : values[field];

  async function submit() {
    if (busy.current || form.blocked) return;
    const body = {
      dns_bind_ip: values.dns_bind_ip.trim(),
      dns_advertised_ip: advertised("dns_advertised_ip").trim(),
      proxy_bind_ip: values.proxy_bind_ip.trim(),
      proxy_advertised_ip: advertised("proxy_advertised_ip").trim(),
    };
    const freeBind = values.free_bind_ip.trim();
    const freeAdvertised = advertised("free_advertised_ip").trim();
    let refused = false;
    const check = (field: keyof typeof values, text: string, optional = false) => {
      // A form shows one field message at a time (setFieldError replaces the last), so the first field that is wrong is the one said.
      if (refused || (text === "" ? optional : looksLikeIp(text))) return;
      refused = true;
      form.setFieldError(field, text === "" ? t("enrol.form.required") : t("enrol.form.invalid"));
    };
    const bound = values.bound_ip.trim();
    check("bound_ip", bound);
    check("dns_bind_ip", body.dns_bind_ip);
    check("proxy_bind_ip", body.proxy_bind_ip);
    if (!same) {
      check("dns_advertised_ip", body.dns_advertised_ip);
      check("proxy_advertised_ip", body.proxy_advertised_ip);
    }
    // The FREE_IP pair is both or neither (SC 5.2b): one given and not the other is said on the empty one.
    check("free_bind_ip", freeBind, freeAdvertised === "");
    if (!same) check("free_advertised_ip", freeAdvertised, freeBind === "");
    else if (freeBind !== "" && freeAdvertised === "") check("free_advertised_ip", freeAdvertised);
    if (refused) return;

    busy.current = true;
    setPending(true);
    setLost(false);
    form.clear();
    try {
      const created = await send(() => create.mutateAsync({...body, bound_ip: bound, ...(freeBind && freeAdvertised ? {free_bind_ip: freeBind, free_advertised_ip: freeAdvertised} : {})}));
      setResult({command: created.install_command, expiresAt: created.expires_at});
      // The command now lives in this component's state only.
      create.reset();
      setValues(EMPTY);
    } catch (error) {
      if (hasCode(error, "address_refused", "service_unavailable")) form.fail(error);
      else if (answerMayBeLost(error)) {
        void queryClient.invalidateQueries({queryKey: nodeKeys.enrollments});
        setLost(true);
      } else form.fail(error);
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  const disabled = pending || writing;
  return (
    <>
      <NodeCard title={t("enrol.form.title")} description={t("enrol.form.text")} testId="enrol-form">
        {full ? (
          <Alert status="warning" data-testid="enrol-full">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{t("enrol.form.full.title")}</Alert.Title>
              <Alert.Description>{t("enrol.form.full.text")}</Alert.Description>
              <div className="mt-2 flex flex-col gap-2">
                <ReplacementSteps />
              </div>
            </Alert.Content>
          </Alert>
        ) : null}
        <AuthForm form={form} onSubmit={() => void submit()}>
          <div className="flex flex-col gap-2">
            <IpField
              name="bound_ip"
              label={t("enrol.form.bound")}
              description={t("enrol.form.boundHint")}
              value={values.bound_ip}
              onChange={(v) => set("bound_ip", v)}
              isDisabled={disabled}
              error={form.fieldMessage("bound_ip")}
              className="sm:max-w-lg"
            />
            {addresses.length > 0 ? (
              <div role="group" aria-labelledby={knownLabel} className="flex min-w-0 flex-col gap-1.5" data-testid="enrol-known">
                <span id={knownLabel} className="text-muted text-xs">
                  {t("enrol.form.known")}
                </span>
                <div className="flex flex-wrap gap-2">
                  {addresses.map((x) => (
                    // A node's name runs to 64 characters and an IPv6 address to 45: the button wraps them instead of leaving a phone.
                    <Button key={x.ip} size="sm" variant="secondary" isDisabled={disabled} className="h-auto min-h-9 max-w-full flex-wrap justify-start py-1.5 text-start whitespace-normal" onPress={() => set("bound_ip", x.ip)}>
                      <span className="min-w-0 [overflow-wrap:anywhere]">{x.node}</span>
                      <Tech className="min-w-0 break-all">{x.ip}</Tech>
                    </Button>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            {FIELDS.filter((f) => !same || f.endsWith("bind_ip")).map((field) => (
              <IpField key={field} name={field} label={fieldLabel(field)} value={values[field]} onChange={(v) => set(field, v)} isDisabled={disabled} error={form.fieldMessage(field)} />
            ))}
          </div>
          <fieldset className="flex min-w-0 flex-col gap-3" data-testid="enrol-free">
            <legend className="text-sm font-medium">{t("enrol.form.freeTitle")}</legend>
            <p className="text-muted text-xs">{t("enrol.form.freeText")}</p>
            <div className="grid gap-4 sm:grid-cols-2">
              {FREE_FIELDS.filter((f) => !same || f === "free_bind_ip").map((field) => (
                <IpField key={field} name={field} label={fieldLabel(field)} value={values[field]} onChange={(v) => set(field, v)} isDisabled={disabled} error={form.fieldMessage(field)} />
              ))}
            </div>
          </fieldset>
          <div className="flex items-center justify-between gap-3">
            <div className="flex min-w-0 flex-col">
              <span className="text-sm font-medium">{t("enrol.form.same")}</span>
              <span className="text-muted text-xs">{t("enrol.form.sameHint")}</span>
            </div>
            <Switch name="same" aria-label={t("enrol.form.same")} isSelected={same} isDisabled={disabled} onChange={setSame}>
              <Switch.Content>
                <Switch.Control>
                  <Switch.Thumb />
                </Switch.Control>
              </Switch.Content>
            </Switch>
          </div>
          {lost ? (
            <Alert status="warning" data-testid="enrol-lost">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description>{t("enrol.form.lost")}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          <FormError error={form.formError} onRetry={() => keepFocus(() => submit())} />
          <OfflineNotice />
          <div className="flex justify-end">
            <PrimaryButton type="submit" isPending={disabled} isDisabled={form.retryIn > 0} data-testid={SUBMIT_ID}>
              {form.retryIn > 0 ? a("settings.retryIn", {seconds: form.retryIn}) : t("enrol.form.submit")}
            </PrimaryButton>
          </div>
        </AuthForm>
      </NodeCard>
      {result ? (
        <OneTimeResult
          returnFocus={() => document.querySelector<HTMLElement>(`[data-testid="${SUBMIT_ID}"]`)}
          title={t("enrol.result.title")}
          intro={
            <>
              {t("enrol.result.intro")} {t("enrol.result.expires", {when: format.dateTime(result.expiresAt)})}
              <span className="mt-2 block">{t("enrol.result.spaceNote")}</span>
            </>
          }
          values={[{id: "command", label: t("enrol.result.command"), value: result.command, copyLabel: t("enrol.result.copy")}]}
          onClose={() => setResult(null)}
        />
      ) : null}
    </>
  );
}
