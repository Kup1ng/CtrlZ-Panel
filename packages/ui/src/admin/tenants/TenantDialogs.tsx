"use client";

import {
  useActivateTenant,
  useDeleteTenant,
  useHoldEndpoint,
  useLogoutUser,
  useReissueOneTimePassword,
  useResetUser,
  useSuspendTenant,
  useUndeleteTenant,
  useUnlockProfile,
  type TenantView,
} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Checkbox, Description, Input, Label, Radio, RadioGroup, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {stripInvisible} from "../../forms/invisible.ts";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {ReasonAction} from "../shared/ReasonAction.tsx";
import {phoneMatches} from "./tenantParts.ts";

// p7-admin-ops 5.2 to 5.7. Every action on one user, each a dialog with a reason and a note (`ReasonAction`) that says what the act does and what it leaves, then the
// fresh code (and the step-up token for the two routes that ask it every time, D88). The page holds ONE `Ask`, so only one of these is mounted at a time, and a dialog
// that is not open holds no state: the reason, the number typed to confirm a deletion and the checkbox of a logout all start empty at every opening.

export type Ask =
  | {kind: "suspend"}
  | {kind: "activate"}
  | {kind: "reset"}
  | {kind: "reissue"}
  | {kind: "logout"}
  | {kind: "delete"}
  | {kind: "undelete"}
  | {kind: "unlock"; profileId: string; name: string}
  | {kind: "hold"; endpointId: string; held: boolean};

/** A one-time password that an answer carries: the page moves it into the state-only panel and nowhere else. */
export type Secret = {title: "reset" | "reissue"; password: string; expiresAt: string | undefined};

export function TenantDialogs({view, ask, onClose, onSecret}: {view: TenantView; ask: Ask | null; onClose: () => void; onSecret: (secret: Secret) => void}) {
  if (!ask) return null;
  switch (ask.kind) {
    case "suspend":
      return <SuspendDialog view={view} onClose={onClose} />;
    case "activate":
      return <ActivateDialog view={view} onClose={onClose} />;
    case "reset":
      return <ResetDialog view={view} onClose={onClose} onSecret={onSecret} />;
    case "reissue":
      return <ReissueDialog view={view} onClose={onClose} onSecret={onSecret} />;
    case "logout":
      return <LogoutDialog view={view} onClose={onClose} />;
    case "delete":
      return <DeleteDialog view={view} onClose={onClose} />;
    case "undelete":
      return <UndeleteDialog view={view} onClose={onClose} />;
    case "unlock":
      return <UnlockDialog view={view} profileId={ask.profileId} name={ask.name} onClose={onClose} />;
    case "hold":
      return <HoldDialog view={view} endpointId={ask.endpointId} held={ask.held} onClose={onClose} />;
  }
}

type P = {view: TenantView; onClose: () => void};

function SuspendDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const suspend = useSuspendTenant(view.tenant_id);
  // 7 of the spec's open questions: the default stops the user's filtered DNS too, with a box to keep it.
  const [stopDns, setStopDns] = useState(true);
  return (
    <ReasonAction
      onClose={onClose}
      status="warning"
      icon={<Icon name="lock" className="size-5" />}
      title={t("tenant.suspend.title")}
      confirmLabel={t("tenant.suspend.confirm")}
      testId="suspend-confirm"
      run={(value) => suspend.mutateAsync({...value, stop_dns: stopDns})}
    >
      <p className="text-sm">{t("tenant.suspend.text")}</p>
      <Checkbox name="stop_dns" isSelected={stopDns} onChange={setStopDns}>
        <Checkbox.Content>
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <span className="text-sm">{t("tenant.suspend.stopDns")}</span>
        </Checkbox.Content>
      </Checkbox>
      <p className="text-muted text-xs">{t(stopDns ? "tenant.suspend.stopOn" : "tenant.suspend.stopOff")}</p>
    </ReasonAction>
  );
}

function ActivateDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const activate = useActivateTenant(view.tenant_id);
  return (
    <ReasonAction
      onClose={onClose}
      status="accent"
      icon={<Icon name="unlock" className="size-5" />}
      title={t("tenant.activate.title")}
      confirmLabel={t("tenant.activate.confirm")}
      testId="activate-confirm"
      run={(value) => activate.mutateAsync(value)}
    >
      <p className="text-sm">{t("tenant.activate.text")}</p>
    </ReasonAction>
  );
}

const RESET_KINDS = ["password", "totp", "passkeys"] as const;

function ResetDialog({view, onClose, onSecret}: P & {onSecret: (secret: Secret) => void}) {
  const t = useTranslations("p7");
  const reset = useResetUser(view.tenant_id, view.user_id);
  const [kind, setKind] = useState<(typeof RESET_KINDS)[number]>("password");
  return (
    <ReasonAction
      onClose={onClose}
      status="warning"
      icon={<Icon name="key" className="size-5" />}
      title={t("tenant.reset.title")}
      confirmLabel={t("tenant.reset.confirm")}
      testId="reset-confirm"
      run={async (value) => {
        const done = await reset.mutateAsync({kind, ...value});
        // The password is in this answer and nowhere else: it goes to the state-only panel and the mutation forgets it.
        if (kind === "password" && done.one_time_password) onSecret({title: "reset", password: done.one_time_password, expiresAt: done.expires_at});
        reset.reset();
      }}
    >
      <p className="text-sm">{t("tenant.reset.text")}</p>
      <RadioGroup name="kind" value={kind} onChange={(next) => setKind(next as (typeof RESET_KINDS)[number])}>
        <Label>{t("tenant.reset.kind")}</Label>
        {RESET_KINDS.map((k) => (
          <Radio key={k} value={k} data-testid={`reset-kind-${k}`}>
            <Radio.Control>
              <Radio.Indicator />
            </Radio.Control>
            <Radio.Content>
              <Label>{t(`tenant.reset.kinds.${k}.title`)}</Label>
              <Description>{t(`tenant.reset.kinds.${k}.text`)}</Description>
            </Radio.Content>
          </Radio>
        ))}
      </RadioGroup>
      <p className="text-muted text-xs">{t("tenant.reset.limits")}</p>
    </ReasonAction>
  );
}

function ReissueDialog({view, onClose, onSecret}: P & {onSecret: (secret: Secret) => void}) {
  const t = useTranslations("p7");
  const reissue = useReissueOneTimePassword(view.tenant_id, view.user_id);
  // The route takes no reason (AUTH 10.7): the audit row and the user's notice are its trail, and the step-up token is asked for it.
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="warning"
      icon={<Icon name="key" className="size-5" />}
      title={t("tenant.reissue.title")}
      confirmLabel={t("tenant.reissue.confirm")}
      testId="reissue-confirm"
      run={async () => {
        const done = await reissue.mutateAsync();
        onSecret({title: "reissue", password: done.one_time_password, expiresAt: done.expires_at});
        reissue.reset();
      }}
    >
      <p className="text-sm">{t("tenant.reissue.text")}</p>
    </ActionDialog>
  );
}

function LogoutDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const logout = useLogoutUser(view.tenant_id, view.user_id);
  const [tokens, setTokens] = useState(false);
  return (
    <ReasonAction
      onClose={onClose}
      status="warning"
      icon={<Icon name="logout" className="size-5" />}
      title={t("tenant.logout.title")}
      confirmLabel={t("tenant.logout.confirm")}
      testId="logout-confirm"
      run={(value) => logout.mutateAsync({...value, tokens})}
    >
      <p className="text-sm">{t("tenant.logout.text", {sessions: view.security.live_sessions})}</p>
      <Checkbox name="tokens" isSelected={tokens} onChange={setTokens}>
        <Checkbox.Content>
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <span className="text-sm">{t("tenant.logout.tokens", {tokens: view.security.live_api_tokens})}</span>
        </Checkbox.Content>
      </Checkbox>
    </ReasonAction>
  );
}

function DeleteDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const del = useDeleteTenant(view.tenant_id);
  const [typed, setTyped] = useState("");
  const [keep, setKeep] = useState(false);
  return (
    <ReasonAction
      onClose={onClose}
      status="danger"
      icon={<Icon name="trash" className="size-5" />}
      title={t("tenant.delete.title")}
      confirmLabel={t("tenant.delete.confirm")}
      testId="delete-confirm"
      blocked={!phoneMatches(typed, view.phone_e164)}
      run={async (value) => {
        await del.mutateAsync({...value, phone: typed.trim(), keep_analytics: keep});
      }}
    >
      <p className="text-sm">{t("tenant.delete.text")}</p>
      <ul className="text-muted list-disc ps-5 text-xs">
        {(["holds", "claims", "sessions", "links", "data"] as const).map((k) => (
          <li key={k}>{t(`tenant.delete.ends.${k}`)}</li>
        ))}
      </ul>
      <p className="text-sm">{t("tenant.delete.undo")}</p>
      <TextField variant="secondary" fullWidth name="phone" value={typed} onChange={(value) => setTyped(stripInvisible(value))}>
        <Label>{t("tenant.delete.phone", {phone: view.phone_e164})}</Label>
        <Input dir="ltr" inputMode="tel" autoComplete="off" className="text-start" data-testid="delete-phone" />
        <Description>{t("tenant.delete.phoneHint")}</Description>
      </TextField>
      <Checkbox name="keep_analytics" isSelected={keep} onChange={setKeep}>
        <Checkbox.Content>
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <span className="text-sm">{t("tenant.delete.keep")}</span>
        </Checkbox.Content>
      </Checkbox>
    </ReasonAction>
  );
}

function UndeleteDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const undelete = useUndeleteTenant(view.tenant_id);
  return (
    <ReasonAction
      onClose={onClose}
      status="accent"
      icon={<Icon name="check" className="size-5" />}
      title={t("tenant.undelete.title")}
      confirmLabel={t("tenant.undelete.confirm")}
      testId="undelete-confirm"
      run={(value) => undelete.mutateAsync(value)}
    >
      <p className="text-sm">{t("tenant.undelete.text")}</p>
    </ReasonAction>
  );
}

function UnlockDialog({view, profileId, name, onClose}: P & {profileId: string; name: string}) {
  const t = useTranslations("p7");
  const unlock = useUnlockProfile(view.tenant_id);
  return (
    <ReasonAction
      onClose={onClose}
      status="warning"
      icon={<Icon name="unlock" className="size-5" />}
      title={t("tenant.unlock.title")}
      confirmLabel={t("tenant.unlock.confirm")}
      testId="unlock-confirm"
      run={(value) => unlock.mutateAsync({...value, profileId})}
    >
      <p className="text-sm">{t.rich("tenant.unlock.text", {name, tech: (chunks) => <bdi dir="auto">{chunks}</bdi>})}</p>
    </ReasonAction>
  );
}

function HoldDialog({view, endpointId, held, onClose}: P & {endpointId: string; held: boolean}) {
  const t = useTranslations("p7");
  const hold = useHoldEndpoint(view.tenant_id);
  return (
    <ReasonAction
      onClose={onClose}
      status={held ? "warning" : "accent"}
      icon={<Icon name={held ? "lock" : "unlock"} className="size-5" />}
      title={t(held ? "tenant.hold.titleOn" : "tenant.hold.titleOff")}
      confirmLabel={t(held ? "tenant.hold.confirmOn" : "tenant.hold.confirmOff")}
      testId="hold-confirm"
      run={(value) => hold.mutateAsync({...value, endpointId, held})}
    >
      <p className="text-sm">{t(held ? "tenant.hold.textOn" : "tenant.hold.textOff")}</p>
    </ReasonAction>
  );
}
