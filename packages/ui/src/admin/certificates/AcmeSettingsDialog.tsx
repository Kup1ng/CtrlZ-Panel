"use client";

import {acmeQueryOptions, useAcceptTerms, useAcmeSettings, useDeactivateAccount, usePutAcme} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {ACME_CAS, type AcmeAccountView, type AcmeCa, type AcmeHostView, type AcmeSettings, type AcmeSettingsPut} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip, Description, FieldError, Input, Label, Switch, TextField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {SectionError} from "../../feedback/SectionError.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {stripInvisible} from "../../forms/invisible.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {ListSkeleton} from "../updates/OpsChrome.tsx";
import {errorKey} from "../updates/opsParts.ts";
import {accountOf, CAA_FRESH_MS, hostSteps} from "./certParts.ts";
import {useNow} from "../updates/useNow.ts";

// p6-ops 10.2, "ACME settings" (`?dialog=acme`). On or off, the CA, the terms of each account with the link and the acceptance, the EAB keys
// (write-only: the page shows that they are stored and never what they are), the staging account that a test uses, Deactivate with the steps of 5.2
// (a lost account shows its `kid_url`), and the automatic panel and admin certificates with the steps of 5.6: the CAA records to copy, whether the
// worker has seen them, and only then the CNAME record. Nothing in the URL but the dialog. Each control is its own write, read against the server's
// settings just before it is sent (`useCheckedWrite`), so another admin's change is never overwritten; EAB is a write of its own and has no draft.

export const ACME_DIALOG = "acme";

/**
 * What the admin has typed or picked and not yet written. It lives in the dialog, not in the EAB part, so that the dialog can ask before it closes
 * on typed keys (the HMAC is a secret to retype), and so that a CA picked here reaches the EAB part: ZeroSSL cannot be written without its keys
 * (`acme_eab_needed`), so the pick waits as a draft until the keys come and both go in one PUT.
 */
type Draft = {
  ca: AcmeCa | null;
  setCa: (ca: AcmeCa | null) => void;
  kid: string;
  setKid: (v: string) => void;
  hmac: string;
  setHmac: (v: string) => void;
};

export function AcmeSettingsDialog() {
  const t = useTranslations("ops");
  const dialog = useUrlDialog("dialog");
  const open = dialog.value === ACME_DIALOG;
  const [ca, setCa] = useState<AcmeCa | null>(null);
  const [kid, setKid] = useState("");
  const [hmac, setHmac] = useState("");
  // The dialog stays mounted while closed, so a draft must not survive into the next opening. The reset happens in the render that sees the
  // close (adjusting state while rendering) and not in an effect, which would paint one frame with the old draft first.
  const [wasOpen, setWasOpen] = useState(open);
  if (wasOpen !== open) {
    setWasOpen(open);
    if (!open) {
      setCa(null);
      setKid("");
      setHmac("");
    }
  }
  const draft: Draft = {ca, setCa, kid, setKid, hmac, setHmac};
  return (
    <UrlModal dialog={dialog} isOpen={open} title={t("acme.title")} className="sm:max-w-2xl" isDirty={kid !== "" || hmac !== ""}>
      {open ? <Body draft={draft} /> : null}
    </UrlModal>
  );
}

/** The part of the settings that every control writes, as one string: two admins' views of it differ when this does. */
const settingsKey = (s: AcmeSettings): string => [s.enabled, s.ca, s.auto_panel, s.auto_admin].join("|");

function Body({draft}: {draft: Draft}) {
  const t = useTranslations("ops");
  const query = useAcmeSettings();
  const s = query.data;
  if (query.isPending) return <ListSkeleton label={t("acme.loading")} rows={2} />;
  if (!s) return <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} />;
  return (
    <div className="flex flex-col gap-6" data-testid="acme-settings">
      <RefreshFailed error={query.error} onRetry={() => query.refetch()} />
      <Controls settings={s} draft={draft} />
      <Accounts settings={s} />
      <Hosts settings={s} />
    </div>
  );
}

/** One write of the settings: the whole object with one change, checked against the server first. */
function useSettingsWrite(settings: AcmeSettings) {
  const put = usePutAcme();
  const errorText = useErrorText();
  const {write, send, pending} = useCheckedWrite();
  const body = (over: Partial<AcmeSettingsPut>): AcmeSettingsPut => ({enabled: settings.enabled, ca: settings.ca, auto_panel: settings.auto_panel, auto_admin: settings.auto_admin, ...over});
  async function change(over: Partial<AcmeSettingsPut>, done?: string): Promise<boolean> {
    try {
      const written = await write({options: acmeQueryOptions(), pick: settingsKey, seen: settingsKey(settings), same: (a, b) => a === b}, () => put.mutateAsync(body(over)));
      if (written && done) toast.success(done);
      return written;
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
      return false;
    }
  }
  return {change, send, pending, errorText};
}

function Controls({settings, draft}: {settings: AcmeSettings; draft: Draft}) {
  const t = useTranslations("ops");
  const {change, pending} = useSettingsWrite(settings);
  const needsKeys = (ca: AcmeCa) => ca === "zerossl" && !accountOf(settings, "zerossl")?.eab_set;
  function pick(next: AcmeCa) {
    if (next === (draft.ca ?? settings.ca)) return;
    // ZeroSSL without stored keys is not sent: the EAB fields appear and the save there carries the CA and the keys together.
    if (needsKeys(next)) {
      draft.setCa(next);
      return;
    }
    draft.setCa(null);
    // The EAB fields show for ZeroSSL or while keys are stored. When the pick leaves them hidden, what was typed there is unsaved text the admin
    // cannot see, so it goes too: otherwise closing the dialog asks to discard changes nobody can find.
    if (next !== "zerossl" && !accountOf(settings, "zerossl")?.eab_set) {
      draft.setKid("");
      draft.setHmac("");
    }
    if (next !== settings.ca) void change({ca: next});
  }
  return (
    <section className="flex flex-col gap-4" aria-labelledby="acme-controls">
      <h3 id="acme-controls" className="text-base font-medium">
        {t("acme.controls.title")}
      </h3>
      <div className="flex items-center justify-between gap-3">
        <div className="flex min-w-0 flex-col">
          <span className="text-sm font-medium">{t("acme.enabled")}</span>
          <span className="text-muted text-xs">{t("acme.enabledHint")}</span>
        </div>
        <Switch aria-label={t("acme.enabled")} isSelected={settings.enabled} isDisabled={pending} onChange={(next) => void change({enabled: next})} data-testid="acme-enabled">
          <Switch.Content>
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
          </Switch.Content>
        </Switch>
      </div>
      <FieldSelect
        label={t("acme.ca")}
        description={t("acme.caHint")}
        value={draft.ca ?? settings.ca}
        isDisabled={pending}
        onChange={(next) => pick(next as AcmeCa)}
        options={ACME_CAS.map((ca) => ({id: ca, label: t(`acme.cas.${ca}`), textValue: t(`acme.cas.${ca}`)}))}
      />
      <EabFields settings={settings} draft={draft} />
    </section>
  );
}

/** The EAB keys. Write-only: two fields, a button, and the fact that keys are stored. The values are cleared once written and never read back. */
function EabFields({settings, draft}: {settings: AcmeSettings; draft: Draft}) {
  const t = useTranslations("ops");
  const {change, pending} = useSettingsWrite(settings);
  const {kid, setKid, hmac, setHmac} = draft;
  const account = accountOf(settings, "zerossl");
  if (settings.ca !== "zerossl" && draft.ca !== "zerossl" && !account?.eab_set) return null;
  // Both are tokens the CA wrote: a pasted one can carry a format character (U+200E from a page, U+200C), which the API refuses with a bare 400 no field can show.
  const cleanKid = stripInvisible(kid).trim();
  const cleanHmac = stripInvisible(hmac).trim();
  const ready = cleanKid !== "" && cleanHmac !== "";
  async function save() {
    if (!ready) return;
    if (await change({...(draft.ca ? {ca: draft.ca} : {}), eab: {kid: cleanKid, hmac: cleanHmac}}, t("acme.eab.saved"))) {
      setKid("");
      setHmac("");
      draft.setCa(null);
    }
  }
  return (
    <div className="flex flex-col gap-3" data-testid="acme-eab">
      <p className="text-sm font-medium">{t("acme.eab.title")}</p>
      <p className="text-muted text-xs">{t("acme.eab.text")}</p>
      {account?.eab_set ? (
        <p className="flex items-center gap-1 text-xs" data-testid="acme-eab-stored">
          <Icon name="check" className="size-3.5" />
          {t("acme.eab.stored")}
        </p>
      ) : null}
      <TextField name="eab_kid" variant="secondary" fullWidth autoComplete="off" isDisabled={pending} value={kid} onChange={setKid}>
        <Label>{t("acme.eab.kid")}</Label>
        <Input dir="ltr" />
      </TextField>
      <TextField name="eab_hmac" variant="secondary" fullWidth autoComplete="off" type="password" isDisabled={pending} value={hmac} onChange={setHmac}>
        <Label>{t("acme.eab.hmac")}</Label>
        <Input dir="ltr" />
        <Description>{t("acme.eab.hmacHint")}</Description>
        <FieldError />
      </TextField>
      <PrimaryButton className="self-start" size="sm" isDisabled={!ready || pending} isPending={pending} onPress={() => void save()} data-testid="acme-eab-save">
        {t("acme.eab.save")}
      </PrimaryButton>
    </div>
  );
}

const ACCOUNT_COLOR = {ready: "success", terms: "warning", new: "default", failed: "danger"} as const;

function Accounts({settings}: {settings: AcmeSettings}) {
  const t = useTranslations("ops");
  // The chosen CA's account and the staging one a test uses (5.2). The third row, the other CA, is shown only when it holds something to deal with.
  const shown = settings.accounts.filter((a) => a.ca === settings.ca || a.ca === "letsencrypt_staging" || a.state !== "new" || a.deactivate_requested);
  return (
    <section className="flex flex-col gap-3" aria-labelledby="acme-accounts">
      <h3 id="acme-accounts" className="text-base font-medium">
        {t("acme.accounts.title")}
      </h3>
      <p className="text-muted text-xs">{t("acme.accounts.text")}</p>
      <ul className="flex flex-col gap-3">
        {shown.map((a) => (
          <li key={a.ca}>
            <Account account={a} settings={settings} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function Account({account, settings}: {account: AcmeAccountView; settings: AcmeSettings}) {
  const t = useTranslations("ops");
  const accept = useAcceptTerms();
  const deactivate = useDeactivateAccount();
  const errorText = useErrorText();
  const {send, pending} = useCheckedWrite();
  const [confirming, setConfirming] = useState(false);
  const lost = account.state === "failed" && account.error_code === "acme_account_lost";
  const name = t(`acme.cas.${account.ca}`);

  async function acceptTerms() {
    if (!account.terms_url) return;
    try {
      await send(() => accept.mutateAsync({ca: account.ca, termsUrl: account.terms_url!}));
      toast.success(t("acme.accounts.accepted", {name}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }
  async function deactivateNow() {
    try {
      await send(() => deactivate.mutateAsync(account.ca));
      setConfirming(false);
      toast.success(t("acme.accounts.deactivateAsked", {name}));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  return (
    <div className="bg-surface-secondary flex flex-col gap-2 rounded-(--radius-box) p-3" data-testid={`acme-account-${account.ca}`} data-state={account.state}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-medium">{name}</span>
        <Chip size="sm" variant="soft" color={ACCOUNT_COLOR[account.state]}>
          <Chip.Label>{t(`acme.accounts.state.${lost ? "lost" : account.state}`)}</Chip.Label>
        </Chip>
      </div>
      {account.state === "terms" && account.terms_url ? (
        <div className="flex flex-col gap-2" data-testid={`acme-terms-${account.ca}`}>
          <p className="text-sm">{t("acme.accounts.termsText")}</p>
          {/* The terms are the CA's own page, read by the admin in a new tab: the panel itself fetches nothing from it (6.5). */}
          <a href={account.terms_url} target="_blank" rel="noopener noreferrer" className="text-sm underline underline-offset-2 [overflow-wrap:anywhere]">
            <Tech>{account.terms_url}</Tech>
          </a>
          <PrimaryButton size="sm" className="self-start" isDisabled={pending} isPending={pending} onPress={() => void acceptTerms()} data-testid={`acme-accept-${account.ca}`}>
            {t("acme.accounts.accept")}
          </PrimaryButton>
        </div>
      ) : null}
      {lost ? (
        <div className="flex flex-col gap-1" data-testid={`acme-lost-${account.ca}`}>
          <p role="alert" className="text-sm text-(--danger-text)">
            {t("acme.accounts.lostText")}
          </p>
          {account.kid_url ? <Tech className="text-xs [overflow-wrap:anywhere]">{account.kid_url}</Tech> : null}
          <p className="text-muted text-xs">{t("acme.accounts.lostSteps")}</p>
        </div>
      ) : account.error_code && !lost ? (
        <p className="text-sm text-(--danger-text)">{t((errorKey(account.error_code) ?? "lastError.unknown") as never)}</p>
      ) : null}
      {account.deactivate_requested ? <p className="text-muted text-xs">{t("acme.accounts.deactivating")}</p> : null}
      {account.state === "ready" && !account.deactivate_requested ? (
        confirming ? (
          <div className="flex flex-col gap-2" data-testid={`acme-deactivate-confirm-${account.ca}`}>
            <p className="text-sm font-medium">{t("acme.accounts.deactivateTitle")}</p>
            <ol className="text-muted flex list-decimal flex-col gap-1 ps-5 text-xs">
              {(["clean", "wait", "newKey", "accept", "caa", "revoke"] as const).map((step) => (
                <li key={step}>{t(`acme.accounts.steps.${step}`)}</li>
              ))}
            </ol>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="danger" isDisabled={pending} isPending={pending} onPress={() => void deactivateNow()} data-testid={`acme-deactivate-${account.ca}`}>
                {t("acme.accounts.deactivateConfirm")}
              </Button>
              <Button size="sm" variant="tertiary" isDisabled={pending} onPress={() => setConfirming(false)}>
                {t("acme.accounts.keep")}
              </Button>
            </div>
          </div>
        ) : (
          <Button size="sm" variant="tertiary" className="self-start" onPress={() => setConfirming(true)} data-testid={`acme-deactivate-open-${account.ca}`}>
            {t("acme.accounts.deactivate")}
          </Button>
        )
      ) : null}
      {settings.ca === account.ca ? null : account.ca === "letsencrypt_staging" ? <p className="text-muted text-xs">{t("acme.accounts.stagingNote")}</p> : null}
    </div>
  );
}

function Hosts({settings}: {settings: AcmeSettings}) {
  const t = useTranslations("ops");
  return (
    <section className="flex flex-col gap-3" aria-labelledby="acme-hosts">
      <h3 id="acme-hosts" className="text-base font-medium">
        {t("acme.hosts.title")}
      </h3>
      <p className="text-muted text-xs">{t("acme.hosts.text")}</p>
      {settings.ca !== "letsencrypt" ? <p className="text-sm" data-testid="acme-hosts-ca">{t("acme.hosts.onlyLetsEncrypt")}</p> : null}
      <ul className="flex flex-col gap-4">
        {settings.hosts.map((h) => (
          <li key={h.kind}>
            <Host host={h} settings={settings} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function Host({host, settings}: {host: AcmeHostView; settings: AcmeSettings}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const now = useNow();
  const {change, pending} = useSettingsWrite(settings);
  const on = host.kind === "panel" ? settings.auto_panel : settings.auto_admin;
  const steps = hostSteps(host, settings);
  const seenFresh = host.caa_seen_at !== undefined && now - Date.parse(host.caa_seen_at) <= CAA_FRESH_MS;
  // The route refuses an ON without Let's Encrypt (`caa_ca`) or without a CAA proof of the last day (`caa_not_seen`); the page does not offer it. An OFF is always open.
  const canSwitchOn = settings.ca === "letsencrypt" && seenFresh;
  // The certificate names every one of these, so each gets the records. The server's target is absolute already.
  const also = host.also_hosts ?? [];
  const cnames = host.cname
    ? [host.cname.name, ...also.map((h) => `_acme-challenge.${h}`)].map((name) => `${name}. CNAME ${host.cname!.target.replace(/\.$/, "")}.`)
    : [];
  return (
    <div className="bg-surface-secondary flex flex-col gap-3 rounded-(--radius-box) p-3" data-testid={`acme-host-${host.kind}`} data-caa-seen={host.caa_seen_at ? "yes" : "no"}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex min-w-0 flex-col">
          <span className="text-sm font-medium">{t(`acme.hosts.${host.kind}`)}</span>
          {[host.host, ...also].map((name) => (
            <Tech key={name} className="text-muted text-xs">{name}</Tech>
          ))}
        </div>
        <Switch
          aria-label={t("acme.hosts.auto", {host: t(`acme.hosts.${host.kind}`)})}
          isSelected={on}
          isDisabled={pending || (!on && !canSwitchOn)}
          onChange={(next) => void change(host.kind === "panel" ? {auto_panel: next} : {auto_admin: next})}
          data-testid={`acme-auto-${host.kind}`}
        >
          <Switch.Content>
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
          </Switch.Content>
        </Switch>
      </div>
      {steps.showCaa ? (
        <div className="flex flex-col gap-2" data-testid={`acme-caa-${host.kind}`}>
          <p className="text-sm font-medium">{t("acme.hosts.caaTitle")}</p>
          <p className="text-muted text-xs">{also.length > 0 ? t("acme.hosts.caaTextBoth") : t("acme.hosts.caaText")}</p>
          <ul className="flex flex-col gap-2">
            {host.caa.map((record) => (
              <li key={record} className="bg-default flex flex-wrap items-center justify-between gap-2 rounded-(--radius-box) p-2">
                <Tech className="text-xs [overflow-wrap:anywhere]">{record}</Tech>
                <CopyButton text={record} label={t("acme.hosts.copyRecord")} />
              </li>
            ))}
          </ul>
          <p className="flex items-center gap-1 text-xs" data-testid={`acme-caa-status-${host.kind}`}>
            <Icon name={steps.caaSeen ? "check" : "info"} className="size-3.5" />
            {steps.caaSeen && host.caa_seen_at ? t("acme.hosts.caaSeen", {when: format.relative(host.caa_seen_at)}) : t("acme.hosts.caaNotSeen")}
          </p>
        </div>
      ) : (
        <p className="text-muted text-xs">{t("acme.hosts.needsAccount")}</p>
      )}
      {steps.showCname && host.cname ? (
        <div className="flex flex-col gap-2" data-testid={`acme-cname-${host.kind}`}>
          <p className="text-sm font-medium">{t("acme.hosts.cnameTitle")}</p>
          <p className="text-muted text-xs">{also.length > 0 ? t("acme.hosts.cnameTextBoth") : t("acme.hosts.cnameText")}</p>
          {cnames.map((record) => (
            <div key={record} className="bg-default flex flex-wrap items-center justify-between gap-2 rounded-(--radius-box) p-2">
              <Tech className="text-xs [overflow-wrap:anywhere]">{record}</Tech>
              <CopyButton text={record} label={t("acme.hosts.copyRecord")} />
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}
