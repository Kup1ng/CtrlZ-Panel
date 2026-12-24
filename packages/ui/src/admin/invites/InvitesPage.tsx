"use client";

import {INVITE_STATES, useInvites, useRenewInvite, useRevokeInvite, type InviteRow, type InviteState} from "@ctrlz/api-client/admin/hooks/invites.ts";
import {useAdminSession} from "@ctrlz/api-client/admin/session.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Alert, Button, buttonVariants, Chip} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Tech} from "../../data/Tech.tsx";
import {ConfirmFrame} from "../../dialog/ConfirmFrame.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {gridOf, restoreFocusLater} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {OneTimeResult} from "../shared/OneTimeResult.tsx";
import {CreateInviteDialog} from "./CreateInviteDialog.tsx";

// Spec 13.2, T-327, T-330. The invites, newest first, never with a link (the API does not keep one in a list). Create is
// the `+` of the header (`?dialog=createInvite`); Revoke is an AlertDialog and `DELETE /invites/{id}`. Only a pending
// invite can be revoked: the other states are history.

const STATE_COLOR = {pending: "accent", used: "success", revoked: "default", expired: "default"} as const;

export function InvitesPage() {
  const t = useTranslations("admin");
  const format = useAppFormat();
  const dialog = useUrlDialog("dialog");
  const p = useTranslations("p7");
  // p7-admin-ops 5.6: the state filter, and "Make a new link" for an invite that is pending or has expired.
  const [state, setState] = useState<InviteState | "all">("all");
  const invites = useInvites(state === "all" ? "" : state);
  const [renewing, setRenewing] = useState<InviteRow | null>(null);
  const [renewed, setRenewed] = useState<{link: string; phone: string} | null>(null);
  const grid = gridState(invites);
  const [revoking, setRevoking] = useState<InviteRow | null>(null);
  // p1-auth 12.5: with no SMS gateway the person who opens a link cannot receive the code that finishes it, so no link is made or
  // remade here and the page offers what does work. Links already made stay listed and can be revoked. While /me is not read yet the
  // page is as usual.
  const {me} = useAdminSession();
  const noSms = me !== undefined && !me.sms_available;

  const columns = useMemo<DataGridColumn<InviteRow>[]>(
    () => [
      {id: "phone", isRowHeader: true, header: t("invites.columns.phone"), minWidth: 170, cell: (i) => <Tech className="text-sm">{i.phone_e164}</Tech>},
      {
        id: "state",
        header: t("invites.columns.state"),
        minWidth: 120,
        cell: (i) => (
          <Chip size="sm" variant="soft" color={STATE_COLOR[i.state]}>
            <Chip.Label>{t(`invites.state.${i.state}`)}</Chip.Label>
          </Chip>
        ),
      },
      {
        id: "user",
        header: p("invites.user"),
        minWidth: 110,
        cell: (i) =>
          i.accepted_tenant_id ? (
            <Link href={`/users/${i.accepted_tenant_id}`} className="text-sm underline underline-offset-2" data-testid={`invite-user-${i.id}`}>
              {p("invites.openUser")}
            </Link>
          ) : (
            <span className="text-muted text-sm">-</span>
          ),
      },
      {id: "locale", header: t("invites.columns.locale"), minWidth: 90, cell: (i) => <Tech className="text-sm">{i.locale}</Tech>},
      {id: "expires", header: t("invites.columns.expires"), minWidth: 160, cell: (i) => <span className="text-muted text-sm">{format.dateTime(i.expires_at)}</span>},
      {id: "created", header: t("invites.columns.created"), minWidth: 160, cell: (i) => <span className="text-muted text-sm">{format.dateTime(i.created_at)}</span>},
      {
        id: "actions",
        header: <span className="sr-only">{t("invites.columns.actions")}</span>,
        width: 250,
        minWidth: 250,
        align: "end",
        cell: (i) => (
          <span className="flex flex-wrap items-center justify-end gap-2">
            {!noSms && (i.state === "pending" || i.state === "expired") ? (
              <Button size="sm" variant="secondary" aria-label={p("invites.renew.row", {phone: i.phone_e164})} onPress={() => setRenewing(i)} data-testid={`invite-renew-${i.id}`}>
                <Icon name="link" className="size-4" />
                {p("invites.renew.action")}
              </Button>
            ) : null}
            {i.state === "pending" ? (
              <Button size="sm" variant="danger-soft" aria-label={t("invites.revoke.row", {phone: i.phone_e164})} onPress={() => setRevoking(i)}>
                <Icon name="trash" className="size-4" />
                {t("invites.revoke.action")}
              </Button>
            ) : null}
          </span>
        ),
      },
    ],
    [t, p, format, noSms],
  );

  return (
    <>
      <PageHeader
        icon="invite"
        title={t("pages.invites.title")}
        subtitle={t("pages.invites.subtitle")}
        onCreate={noSms ? undefined : () => dialog.open("createInvite")}
        createLabel={t("invites.create.open")}
      />
      {noSms ? (
        <Alert status="warning" className="mb-4" data-testid="invites-no-sms">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t("invites.noSms.text")}</Alert.Description>
          </Alert.Content>
          <Link href="/users?dialog=createUser" className={buttonVariants({variant: "secondary", size: "sm"})}>
            {t("invites.noSms.createUser")}
          </Link>
        </Alert>
      ) : null}
      <div className="mb-4 max-w-56" data-testid="invites-filter">
        <FieldSelect
          name="state"
          label={p("invites.filter")}
          value={state}
          onChange={(next) => setState(next as InviteState | "all")}
          options={[{id: "all", label: p("invites.all"), textValue: p("invites.all")}, ...INVITE_STATES.map((id) => ({id, label: t(`invites.state.${id}`), textValue: t(`invites.state.${id}`)}))]}
        />
      </div>
      <PagedGrid
        {...grid}
        label={t("invites.gridLabel")}
        columns={columns}
        getRowId={(i) => i.id}
        minWidth="min-w-[58rem]"
        empty={{
          icon: "invite",
          title: t("invites.empty.title"),
          description: noSms ? undefined : t("invites.empty.text"),
          action: noSms ? undefined : <PrimaryButton onPress={() => dialog.open("createInvite")}>{t("invites.create.open")}</PrimaryButton>,
        }}
      />
      <CreateInviteDialog dialog={dialog} blocked={noSms} />
      <RevokeDialog invite={revoking} onClose={() => setRevoking(null)} />
      {renewing ? <RenewDialog invite={renewing} onClose={() => setRenewing(null)} onRenewed={(link) => setRenewed({link, phone: renewing.phone_e164})} /> : null}
      {renewed ? (
        <OneTimeResult
          title={t("invites.result.title")}
          intro={p("invites.renew.intro", {phone: renewed.phone})}
          values={[{id: "link", label: t("invites.result.link"), value: renewed.link, copyLabel: t("invites.result.copyLink")}]}
          onClose={() => setRenewed(null)}
          returnFocus={() => gridOf(t("invites.gridLabel"))}
        />
      ) : null}
    </>
  );
}

function RevokeDialog({invite, onClose}: {invite: InviteRow | null; onClose: () => void}) {
  const t = useTranslations("admin");
  const c = useTranslations("common");
  const errorText = useErrorText();
  const revoke = useRevokeInvite();
  // The revoke needs the fresh TOTP window: the dialog opens and the call is repeated once (admin-fresh, gate-r32-3).
  const {send} = useCheckedWrite();
  const [error, setError] = useState<unknown>(null);

  function close() {
    // Escape, the X and Cancel all end here; while the call is in flight the dialog stays, or its failure would be set on a closed dialog (WF2-r1-2).
    if (revoke.isPending) return;
    setError(null);
    revoke.reset();
    onClose();
    // The Revoke button this dialog came from leaves with the pending state, so React Aria has nothing to give the focus back to (wp10-r7-1).
    restoreFocusLater(() => gridOf(t("invites.gridLabel")));
  }

  return (
    <ConfirmFrame
      isOpen={invite !== null}
      onOpenChange={(open) => !open && close()}
      status="danger"
      icon={<Icon name="trash" className="size-5" />}
      title={t("invites.revoke.title")}
      footer={
        <>
          <Button slot="close" variant="tertiary" isDisabled={revoke.isPending}>
            {c("cancel")}
          </Button>
          <Button
            variant="danger"
            isPending={revoke.isPending}
            onPress={async () => {
              if (!invite) return;
              setError(null);
              try {
                await send(() => revoke.mutateAsync(invite.id));
                close();
              } catch (failure) {
                // A revoked or used invite answers not_found or conflict: the list is asked again either way, so the row is right.
                setError(failure);
              }
            }}
          >
            {t("invites.revoke.confirm")}
          </Button>
        </>
      }
    >
      <p>{t.rich("invites.revoke.text", {phone: invite?.phone_e164 ?? "", tech: (chunks) => <Tech>{chunks}</Tech>})}</p>
      {error ? (
        <p role="alert" className="mt-3 text-sm text-(--danger-text)">
          {errorText(error)}
        </p>
      ) : null}
    </ConfirmFrame>
  );
}

function RenewDialog({invite, onClose, onRenewed}: {invite: InviteRow; onClose: () => void; onRenewed: (link: string) => void}) {
  const p = useTranslations("p7");
  const renew = useRenewInvite();
  // The old link stops working and a new one is made for the same phone, so the dialog says that before the fresh code is asked.
  return (
    <ActionDialog
      open
      onClose={onClose}
      status="warning"
      icon={<Icon name="link" className="size-5" />}
      title={p("invites.renew.title")}
      confirmLabel={p("invites.renew.confirm")}
      testId="renew-confirm"
      run={async () => {
        const done = await renew.mutateAsync(invite.id);
        onRenewed(done.link);
        renew.reset();
      }}
    >
      <p className="text-sm">{p.rich("invites.renew.text", {phone: invite.phone_e164, tech: (chunks) => <Tech>{chunks}</Tech>})}</p>
    </ActionDialog>
  );
}
