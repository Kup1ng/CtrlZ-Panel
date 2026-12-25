"use client";

import {useEnrollments, useSetEnrollmentSource, type NodeEnrollmentRow} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import {useReportDirty} from "../../dialog/useReportDirty.ts";
import {pushDialogParams, type UrlDialog} from "../../dialog/useUrlDialog.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {keepFocus} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {IpField} from "./IpField.tsx";
import {awaitingHost, looksLikeIp} from "./nodeParts.ts";

// p4-nodes 4.2a item 5: the one address port 9443 is open for, changed in place while the install command still waits for its host. Bound
// to `?dialog=enrolSource&enrollmentId=<id>` like the confirmation. Nothing here is secret: the token and the command are not touched. After
// the change the dialog stays and says what to do next, because the admin's next step is on the host and not on this page.

export const openSourceDialog = (enrollmentId: string) => pushDialogParams({dialog: "enrolSource", enrollmentId});

// What the record said when the dialog opened on it. The list is polled and whoever holds the token decides `refused_from`, so an address
// read from the record on every render could change between the admin's look at it and the press of the button.
type Opened = {id: string; from: string | null; address: string};

const tech = (chunks: React.ReactNode) => <Tech>{chunks}</Tech>;

export function EnrolSourceDialog({dialog, enrollmentId, onClose}: {dialog: UrlDialog; enrollmentId: string | null; onClose: () => void}) {
  const t = useTranslations("nodes");
  const open = dialog.value === "enrolSource" && enrollmentId !== null;
  const list = useEnrollments();
  const row = list.data?.pages.flatMap((p) => p.items).find((e) => e.id === enrollmentId);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  // The address that was just written. Forgotten while rendering once the dialog has gone, also by browser Back, so the next opening
  // starts with the field and not with the last answer (the way DialogFrame forgets its question).
  const [changed, setChanged] = useState<string | null>(null);
  if (!open && changed !== null) setChanged(null);
  const [opened, setOpened] = useState<Opened | null>(null);
  if (!open && opened !== null) setOpened(null);
  if (open && row && opened?.id !== row.id) setOpened({id: row.id, from: row.refused_from ?? null, address: row.refused_from ?? row.bound_ip ?? ""});
  const title = changed !== null ? t("enrol.source.doneTitle") : opened?.from ? t("enrol.source.allowTitle") : t("enrol.source.changeTitle");
  return (
    <UrlModal dialog={{isOpen: open, close: onClose}} isOpen={open} isLocked={busy} isDirty={dirty} title={title}>
      {!open ? null : changed !== null ? (
        <Changed ip={changed} onClose={onClose} />
      ) : list.isPending ? (
        <BlockSkeleton height="h-40" />
      ) : row && awaitingHost(row) && opened ? (
        <SourceForm key={row.id} row={row} opened={opened} onClose={onClose} onBusy={setBusy} onDirty={setDirty} onChanged={setChanged} />
      ) : (
        <Closed onClose={onClose} />
      )}
    </UrlModal>
  );
}

function Changed({ip, onClose}: {ip: string; onClose: () => void}) {
  const t = useTranslations("nodes");
  const c = useTranslations("common");
  const done = useRef<HTMLButtonElement>(null);
  // The form that held the focus has just left, so it goes to the one control left (not the autoFocus prop, jsx-a11y/no-autofocus).
  useEffect(() => done.current?.focus(), []);
  return (
    <div className="flex flex-col gap-4" data-testid="source-changed">
      <p role="status" className="text-sm [overflow-wrap:anywhere]">
        {t.rich("enrol.source.doneText", {ip, tech})}
      </p>
      <PrimaryButton ref={done} className="self-end" onPress={onClose}>
        {c("done")}
      </PrimaryButton>
    </div>
  );
}

function Closed({onClose}: {onClose: () => void}) {
  const t = useTranslations("nodes");
  const c = useTranslations("common");
  return (
    <div className="flex flex-col gap-3" data-testid="source-closed">
      <p className="text-sm">{t("enrol.source.closed")}</p>
      <Button variant="tertiary" className="self-end" onPress={onClose}>
        {c("back")}
      </Button>
    </div>
  );
}

function SourceForm({
  row,
  opened,
  onClose,
  onBusy,
  onDirty,
  onChanged,
}: {
  row: NodeEnrollmentRow;
  opened: Opened;
  onClose: () => void;
  onBusy: (busy: boolean) => void;
  onDirty: (dirty: boolean) => void;
  onChanged: (ip: string) => void;
}) {
  const t = useTranslations("nodes");
  const c = useTranslations("common");
  const a = useTranslations("admin");
  const change = useSetEnrollmentSource();
  const {send, pending} = useCheckedWrite();
  const form = useAdminForm({focus: "bound_ip"});
  // What the hub saw, or else what was bound, as it stood at the opening, until the admin types. A later call from yet another address is
  // said under it and never moved into the field.
  const [typed, setTyped] = useState<string | null>(null);
  const address = typed ?? opened.address;
  const later = row.refused_from && row.refused_from !== opened.from ? row.refused_from : null;
  const busy = useRef(false);
  useReportDirty(typed !== null, onDirty);

  async function submit() {
    if (busy.current || form.blocked) return;
    const boundIp = address.trim();
    if (!looksLikeIp(boundIp)) {
      form.setFieldError("bound_ip", boundIp === "" ? t("enrol.form.required") : t("enrol.form.invalid"));
      return;
    }
    busy.current = true;
    onBusy(true);
    form.clear();
    try {
      await send(() => change.mutateAsync({id: row.id, bound_ip: boundIp}));
      onChanged(boundIp);
    } catch (error) {
      // The route's field codes (p4-nodes 4.2a item 2) have their own sentence under the field, from `admin.fieldErrors.bound_ip`.
      if (!isHandledError(error)) form.fail(error);
    } finally {
      busy.current = false;
      onBusy(false);
    }
  }

  return (
    <AuthForm form={form} onSubmit={() => void submit()}>
      {opened.from ? (
        <p className="text-sm font-medium [overflow-wrap:anywhere]" data-testid="source-from">
          {t.rich("enrol.source.from", {ip: opened.from, tech})} {t("enrol.source.only")}
        </p>
      ) : null}
      <p className="text-muted text-sm">{t("enrol.source.text")}</p>
      <IpField
        name="bound_ip"
        label={t("enrol.form.bound")}
        value={address}
        onChange={(value) => {
          setTyped(value);
          form.clearField("bound_ip");
        }}
        isDisabled={pending}
        error={form.fieldMessage("bound_ip")}
      />
      <div role="status" aria-live="polite" className="empty:hidden" data-testid="source-later">
        {later ? (
          <p className="flex items-start gap-2 text-sm font-medium [overflow-wrap:anywhere]">
            <Icon name="warning" className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0">
              {t.rich("enrol.source.later", {ip: later, tech})} {t("enrol.source.only")}
            </span>
          </p>
        ) : null}
      </div>
      <FormError error={form.formError} onRetry={() => keepFocus(() => submit())} />
      <OfflineNotice />
      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button variant="tertiary" isDisabled={pending} onPress={onClose}>
          {c("cancel")}
        </Button>
        <PrimaryButton type="submit" isPending={pending} isDisabled={form.retryIn > 0} data-testid="source-submit">
          {form.retryIn > 0 ? a("settings.retryIn", {seconds: form.retryIn}) : opened.from ? t("enrol.refused.allow") : t("enrol.list.change")}
        </PrimaryButton>
      </div>
    </AuthForm>
  );
}
