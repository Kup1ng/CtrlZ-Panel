"use client";

import {useAcceptTerms, useAcmeSettings, useDeactivateAccount} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {ACME_CAS, type AcmeAccountView, type AcmeCa, type AcmeSettings} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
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
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {ListSkeleton} from "../updates/OpsChrome.tsx";
import {errorKey} from "../updates/opsParts.ts";
import {accountOf} from "./certParts.ts";
import {useAcmeWrite} from "./useAcmeWrite.ts";

// p6-ops 10.2, "ACME settings" (`?dialog=acme`). On or off, the CA, the terms of each account with the link and the acceptance, the EAB keys
// (write-only: the page shows that they are stored and never what they are), the staging account that a test uses, Deactivate with the steps of 5.2
// (a lost account shows its `kid_url`). The records of the panel, admin and claim page hosts and their switches are on the cards of the page
// (5.11 item 10). Nothing in the URL but the dialog. Each control is its own write, read against the server's settings just before it is sent
// (`useCheckedWrite`), so another admin's change is never overwritten; EAB is a write of its own and has no draft.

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
      <p className="text-muted text-xs" data-testid="acme-hosts-moved">
        {t("acme.hosts.onCards")}
      </p>
    </div>
  );
}

function Controls({settings, draft}: {settings: AcmeSettings; draft: Draft}) {
  const t = useTranslations("ops");
  const {change, pending} = useAcmeWrite(settings);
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
  const {change, pending} = useAcmeWrite(settings);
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
