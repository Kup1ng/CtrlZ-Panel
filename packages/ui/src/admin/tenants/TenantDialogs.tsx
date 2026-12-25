"use client";

import {
  useActivateTenant,
  useAddIpRange,
  useCancelUserPhoneChange,
  useChangeUserPhone,
  tenantQueryOptions,
  useDeleteTenant,
  useHoldEndpoint,
  useLogoutUser,
  useReissueOneTimePassword,
  useResetUser,
  useSuspendTenant,
  useTenant,
  useUndeleteTenant,
  useUnlockProfile,
  type TenantView,
} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {useAdminClockOffset} from "@ctrlz/api-client/admin/clockSkew.ts";
import {useAdminSession} from "@ctrlz/api-client/admin/session.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Checkbox, Description, Input, Label, Radio, RadioGroup, TextField} from "@heroui/react";
import {useQuery} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useFieldErrorText} from "../../feedback/errorText.ts";
import {stripInvisible} from "../../forms/invisible.ts";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {ADMIN_FIELD_ERRORS} from "../shared/useAdminForm.ts";
import {ReasonAction} from "../shared/ReasonAction.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {parseRange, phoneMatches, recentPresses, resetWithoutSms, undeleteHolds, undeleteNeedsActivation} from "./tenantParts.ts";

// p7-admin-ops 5.2 to 5.7. Every action on one user, each a dialog with a reason and a note (`ReasonAction`) that says what the act does and what it leaves, then the
// fresh code (and the step-up token for the two routes that ask it every time, D88). The page holds ONE `Ask`, so only one of these is mounted at a time, and a dialog
// that is not open holds no state: the reason, the number typed to confirm a deletion and the checkbox of a logout all start empty at every opening.

export type Ask =
  | {kind: "suspend"}
  | {kind: "activate"}
  | {kind: "reset"}
  | {kind: "reissue"}
  | {kind: "changePhone"}
  | {kind: "cancelPhone"}
  | {kind: "logout"}
  | {kind: "delete"}
  | {kind: "undelete"}
  | {kind: "unlock"; profileId: string; name: string}
  | {kind: "hold"; endpointId: string; held: boolean}
  | {kind: "range"; endpointId: string};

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
    case "changePhone":
      return <ChangePhoneDialog view={view} onClose={onClose} />;
    case "cancelPhone":
      return <CancelPhoneDialog view={view} onClose={onClose} />;
    case "delete":
      return <DeleteDialog view={view} onClose={onClose} />;
    case "undelete":
      return <UndeleteDialog view={view} onClose={onClose} />;
    case "unlock":
      return <UnlockDialog view={view} profileId={ask.profileId} name={ask.name} onClose={onClose} />;
    case "hold":
      return <HoldDialog view={view} endpointId={ask.endpointId} held={ask.held} onClose={onClose} />;
    case "range":
      return <RangeDialog view={view} endpointId={ask.endpointId} onClose={onClose} />;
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
  const {me} = useAdminSession();
  // The dialog's own opening time: only an expiry hours old or ahead is judged by it, and the server judges again.
  const [openedAt] = useState(() => Date.now());
  const deadEnd = me !== undefined && !me.sms_available ? resetWithoutSms(kind, view.security, openedAt) : null;
  return (
    <ReasonAction
      blocked={deadEnd !== null}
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
      {deadEnd ? (
        <Alert status="warning" data-testid="reset-no-sms">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t(`tenant.reset.noSms.${deadEnd}`)}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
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

// p7-admin-ops 5.12. The number is typed once and shown back masked: the API judges it, and a number another account holds reads as "cannot
// be used" with nothing about whose it is. The dialog says what protects the person, so the admin can tell the caller what to expect.
function ChangePhoneDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const fieldText = useFieldErrorText(ADMIN_FIELD_ERRORS);
  const change = useChangeUserPhone(view.tenant_id, view.user_id);
  const [phone, setPhone] = useState("");
  const [failure, setFailure] = useState<unknown>(null);
  return (
    <ReasonAction
      onClose={onClose}
      status="warning"
      icon={<Icon name="edit" className="size-5" />}
      title={t("tenant.changePhone.title")}
      confirmLabel={t("tenant.changePhone.confirm")}
      testId="change-phone-confirm"
      blocked={phone.trim() === ""}
      run={async (value) => {
        setFailure(null);
        try {
          await change.mutateAsync({...value, phone: phone.trim()});
        } catch (error) {
          setFailure(error);
          throw error;
        }
      }}
    >
      <p className="text-sm">{t("tenant.changePhone.text")}</p>
      <p className="text-muted text-xs">{t("tenant.changePhone.totp")}</p>
      <TextField
        variant="secondary"
        fullWidth
        name="phone"
        value={phone}
        onChange={(value) => {
          setFailure(null);
          setPhone(stripInvisible(value));
        }}
      >
        <Label>{t("tenant.changePhone.phone")}</Label>
        <Input dir="ltr" inputMode="tel" autoComplete="off" className="text-start" data-testid="change-phone-number" />
        <Description>{t("tenant.changePhone.phoneHint")}</Description>
      </TextField>
      {hasCode(failure, "validation_failed") ? (
        <ul role="alert" className="list-disc ps-5 text-sm text-(--danger-text)" data-testid="change-phone-fields">
          {(failure.fields ?? []).map((f) => (
            <li key={`${f.name}:${f.code}`}>{fieldText(f.code, f.name)}</li>
          ))}
        </ul>
      ) : null}
    </ReasonAction>
  );
}

function CancelPhoneDialog({view, onClose}: P) {
  const t = useTranslations("p7");
  const cancel = useCancelUserPhoneChange(view.tenant_id, view.user_id);
  return (
    <ReasonAction
      onClose={onClose}
      status="accent"
      icon={<Icon name="close" className="size-5" />}
      title={t("tenant.cancelPhone.title")}
      confirmLabel={t("tenant.cancelPhone.confirm")}
      testId="cancel-phone-confirm"
      run={(value) => cancel.mutateAsync(value)}
    >
      <p className="text-sm">{t("tenant.cancelPhone.text")}</p>
    </ReasonAction>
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
  const format = useAppFormat();
  // The last day of the undo, counted by the server and asked again at every opening: the page behind the dialog may be hours old (5.11).
  const latest = useQuery({...tenantQueryOptions(view.tenant_id), refetchOnMount: "always"});
  const date = format.dateTime((latest.data ?? view).delete_undo_until);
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
      <p className="text-sm">{t("tenant.delete.undo", {date})}</p>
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
  const format = useAppFormat();
  const until = view.erasure?.undo_until;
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
      {/* A user's own deletion can be taken back too, so the admin is told whose it was before confirming. */}
      {view.erasure ? <p className="text-sm">{t(view.erasure.requested_by === "user" ? "tenant.undelete.byUser" : "tenant.undelete.byAdmin")}</p> : null}
      {/* An account that was suspended when it was ended comes back suspended, so the dialog must not promise an active one (ACCOUNT-S4-1). */}
      <p className="text-sm">{t(view.erasure?.returns_suspended ? "tenant.undelete.textSuspended" : "tenant.undelete.text")}</p>
      {view.erasure?.claim_suspensions_ended ? <p className="text-sm">{t("tenant.undelete.claims")}</p> : null}
      {undeleteHolds(view) ? <p className="text-sm">{t("tenant.undelete.hold")}</p> : null}
      {undeleteNeedsActivation(view) ? <p className="text-sm">{t("tenant.undelete.activateFirst")}</p> : null}
      {until ? <p className="text-muted text-xs">{t("tenant.undelete.until", {date: format.dateTime(until)})}</p> : null}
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

/**
 * Add an address range to one Endpoint (p7-admin-ops 6.5, owner answer 67). The cidr field keeps Confirm off until the text is a canonical IPv4 prefix from /24 to /32,
 * and the page says what it can see: which presses of this Endpoint's link inside the range are less than a day old (this account's claims only, so it is a hint and
 * never a block), and in a sentence what the server will check across other accounts. A refusal reads in the words of its code under the form, and two of its
 * answers get a line of their own: a range that holds a node's address (with the way to the Nodes page) and one that overlaps something.
 */
export function RangeDialog({view, endpointId, onClose}: P & {endpointId: string}) {
  const t = useTranslations("p7");
  const fieldText = useFieldErrorText(ADMIN_FIELD_ERRORS);
  const add = useAddIpRange(view.tenant_id);
  const [cidr, setCidr] = useState("");
  const [failure, setFailure] = useState<unknown>(null);
  const format = useAppFormat();
  // The page asks again only when the admin does (never on a timer: each request would slide the session's idle limit), so a press the user makes while the
  // dialog is open shows after "Check again". `view` is the page's copy of the same query, so the answer arrives through the props.
  const account = useTenant(view.tenant_id);
  // The clock is read when the dialog opens and at each check, not at each render: the list must not change under the admin's hands. The offset turns it into
  // the server's time, which `proven_at` is written in; without it a browser that runs ahead would drop presses that still count.
  const [readAt, setReadAt] = useState(() => Date.now());
  const now = readAt + (useAdminClockOffset() ?? 0);
  const checkAgain = () => {
    setReadAt(Date.now());
    return account.refetch();
  };
  const parsed = parseRange(cidr);
  const presses = parsed.ok ? recentPresses(view, endpointId, cidr.trim(), now) : [];
  const node = hasCode(failure, "ip_unavailable") && (failure.fields ?? []).some((f) => f.code === "node_address");
  // A refusal belongs to the cidr that was sent: once it is edited, the lines under the form no longer describe it.
  const editCidr = (value: string) => {
    setFailure(null);
    setCidr(stripInvisible(value));
  };
  return (
    <ReasonAction
      onClose={onClose}
      status="accent"
      icon={<Icon name="plus" className="size-5" />}
      title={t("tenant.range.title")}
      confirmLabel={t("tenant.range.confirm")}
      testId="range-confirm"
      blocked={!parsed.ok}
      run={async (value) => {
        setFailure(null);
        try {
          await add.mutateAsync({...value, cidr: cidr.trim(), endpointId});
        } catch (error) {
          // The dialog still shows the refusal in the words of its code; this keeps the answer so two of them can say more.
          setFailure(error);
          throw error;
        }
      }}
    >
      <p className="text-sm">{t("tenant.range.text")}</p>
      <TextField variant="secondary" fullWidth name="cidr" value={cidr} onChange={editCidr}>
        <Label>{t("tenant.range.cidr")}</Label>
        <Input dir="ltr" autoComplete="off" placeholder="203.0.113.0/24" className="text-start" data-testid="range-cidr" />
        <Description>{t("tenant.range.cidrHint")}</Description>
      </TextField>
      <section className="flex flex-col gap-2" aria-label={t("tenant.range.checks")} data-testid="range-checks">
        <h3 className="text-sm font-medium">{t("tenant.range.checks")}</h3>
        {presses.length > 0 ? (
          <>
            <p className="text-sm">{t("tenant.range.pressed")}</p>
            <ul className="text-muted flex flex-col gap-1 text-xs" data-testid="range-presses">
              {presses.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-x-3">
                  <Tech>{c.cidr}</Tech>
                  {/* recentPresses keeps only claims that have a time. */}
                  <time dateTime={c.proven_at}>{format.dateTime(c.proven_at!)}</time>
                </li>
              ))}
            </ul>
          </>
        ) : (
          <p role="status" className="text-sm text-(--warning-text)" data-testid="range-no-press">
            {t("tenant.range.pressedNone")}
          </p>
        )}
        <Button size="sm" variant="secondary" className="self-start" isPending={account.isFetching} onPress={() => void checkAgain()} data-testid="range-check-again">
          {t("tenant.range.checkAgain")}
        </Button>
        <RefreshFailed error={account.error} onRetry={checkAgain} />
        <p className="text-muted text-xs">{t("tenant.range.overlap")}</p>
        <p className="text-muted text-xs">{t("tenant.range.absorbs")}</p>
      </section>
      {hasCode(failure, "ip_unavailable") && !node ? (
        <p role="alert" className="text-sm text-(--danger-text)" data-testid="range-unavailable">
          {t("tenant.range.unavailable")}
        </p>
      ) : null}
      {node ? (
        <p role="alert" className="text-sm text-(--danger-text)" data-testid="range-node">
          {fieldText("node_address", "cidr")}{" "}
          <Link href="/nodes" className="underline underline-offset-2" data-testid="range-node-link">
            {t("tenant.range.nodesLink")}
          </Link>
        </p>
      ) : null}
      {hasCode(failure, "validation_failed") ? (
        <ul role="alert" className="list-disc ps-5 text-sm text-(--danger-text)" data-testid="range-fields">
          {(failure.fields ?? []).map((f) => (
            <li key={`${f.name}:${f.code}`}>{fieldText(f.code, f.name)}</li>
          ))}
        </ul>
      ) : null}
    </ReasonAction>
  );
}
