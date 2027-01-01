"use client";

import {ADMIN_REASONS, type AdminReason} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {Description, Input, Label, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState, type ReactNode} from "react";

import {stripInvisible} from "../../forms/invisible.ts";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {FieldSelect} from "./FieldSelect.tsx";
import {NOTE_MAX, reasonBody, type ReasonValue} from "./reason.ts";

// p7-admin-ops 4 and 5.1: every action on a user, a claim or a profile lock "opens a dialog with reason and note, then the fresh TOTP wrapper". This is that
// dialog: the confirmation of `ActionDialog` (so the write goes through `useCheckedWrite().send`, the fresh code and the step-up token are asked there, and a
// refusal reads in the dialog in the words of its code) with the closed list of reasons and an optional note above the confirm. The confirm stays off until a
// reason is chosen, because the API refuses a request without one and the admin should not meet that as a failure. The state lives here and the caller mounts
// the dialog only while it is open, so every opening starts empty: a reason picked for one user never carries to the next action.

export function ReasonAction({
  onClose,
  status = "danger",
  icon,
  title,
  confirmLabel,
  children,
  run,
  onDone,
  testId,
  blocked = false,
}: {
  onClose: () => void;
  status?: "accent" | "warning" | "danger";
  icon: ReactNode;
  title: ReactNode;
  confirmLabel: string;
  /** What the dialog says about the act: what it does and what it leaves. */
  children?: ReactNode;
  run: (value: ReasonValue) => Promise<unknown>;
  onDone?: () => void;
  testId?: string;
  /** The page knows the call would be refused. */
  blocked?: boolean;
}) {
  const t = useTranslations("p7");
  const [reason, setReason] = useState<AdminReason | null>(null);
  const [note, setNote] = useState("");

  return (
    <ActionDialog
      open
      onClose={onClose}
      status={status}
      icon={icon}
      title={title}
      confirmLabel={confirmLabel}
      testId={testId}
      blocked={blocked || reason === null}
      run={() => run(reasonBody(reason!, note))}
      onDone={onDone}
    >
      {children}
      <FieldSelect
        name="reason"
        label={t("reason.label")}
        placeholder={t("reason.placeholder")}
        value={reason}
        onChange={(next) => setReason(next as AdminReason)}
        options={ADMIN_REASONS.map((id) => ({id, label: t(`reason.${id}`), textValue: t(`reason.${id}`)}))}
      />
      <TextField variant="secondary" fullWidth name="note" value={note} onChange={(value) => setNote(stripInvisible(value).slice(0, NOTE_MAX))}>
        <Label>{t("reason.note")}</Label>
        <Input autoComplete="off" maxLength={NOTE_MAX} data-testid="reason-note" />
        <Description>{t("reason.noteHint")}</Description>
      </TextField>
    </ActionDialog>
  );
}
