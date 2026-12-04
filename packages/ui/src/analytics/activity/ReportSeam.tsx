"use client";

import {useSendFeedback} from "@ctrlz/api-client/hooks/apiTokens.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button, Description, FieldError, Label, TextArea, TextField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useRef, useState, type ReactNode} from "react";

import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError} from "../../forms/FormError.tsx";
import {cleanMultiline, nameLength} from "../../forms/invisible.ts";
import {SubmitButton} from "../../forms/SubmitButton.tsx";
import {useApiForm} from "../../forms/useApiForm.ts";

// SEAM, package C6: this is C6's `analytics/ReportDialog.tsx` (Domain Test) as it stands in its branch, with the same props and the texts under
// `log.report` for the Activity Log. This branch does not have C6's file, so the dialog is kept here; the integration deletes this file and imports
// C6's from `../ReportDialog.tsx` (the one-line change is in `ActivityLogScreen.tsx`), with `source` words added to its default body if wanted.
//
// Report (spec p5 8.7, 10.3; T-306): a false positive on a blocked name, a false negative on a bypassed one. It is `POST /feedback` with a
// `context`, stored for the tenant and shown only to the admin (P7). The dialog says what is sent, and the comment is optional: a report with
// no words carries a line of its own, because the API wants a body of at least one character.
//
// State only, like the feedback dialog: what a person writes is not put in the address, and the draft goes with the dialog.

const MAX = 4000;

export type ReportKind = "false_positive" | "false_negative";

export type ReportContext = {
  domain?: string;
  endpoint_id?: string;
  profile_id?: string;
  action?: "block" | "bypass" | "redirect";
  stage?: number;
  ref?: string;
};

export type ReportDialogProps = {
  isOpen: boolean;
  onClose: () => void;
  kind: ReportKind;
  context: ReportContext;
  /** What the dialog lists as sent, in words: the domain, the Endpoint, the profile and what was decided. Names, never ids. */
  facts: {label: string; value: ReactNode}[];
};

export function ReportDialog({isOpen, ...rest}: ReportDialogProps) {
  // Mounted only while open, so each opening starts with an empty comment.
  return isOpen ? <ReportBody {...rest} /> : null;
}

function ReportBody({onClose, kind, context, facts}: Omit<ReportDialogProps, "isOpen">) {
  const t = useTranslations("analytics");
  const e = useTranslations("errors");
  const c = useTranslations("common");
  const f = useAppFormat();
  const send = useSendFeedback();
  const form = useApiForm({focus: "body"});
  const [body, setBody] = useState("");
  const busy = useRef(false);
  const length = nameLength(body);

  const close = () => {
    if (send.isPending) return;
    onClose();
  };

  async function submit() {
    if (busy.current || form.blocked) return;
    const text = cleanMultiline(body);
    if (nameLength(text) > MAX) return form.setFieldError("body", e("fields.too_long"));
    busy.current = true;
    form.clear();
    try {
      await send.mutateAsync({kind, body: text === "" ? t(`log.report.defaultBody.${kind}`) : text, context});
      toast.success(t("log.report.sent"));
      onClose();
    } catch (error) {
      form.fail(error, {field: "body"});
    } finally {
      busy.current = false;
    }
  }

  return (
    <DialogFrame isOpen onClose={close} isLocked={send.isPending} isDirty={body.trim() !== ""} title={t(`log.report.title.${kind}`)}>
      <AuthForm form={form} onSubmit={() => void submit()}>
        <p className="text-muted text-sm">{t(`log.report.text.${kind}`)}</p>
        <dl className="bg-surface-secondary grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 rounded-xl p-3 text-sm" aria-label={t("log.report.sentTitle")} data-testid="report-facts">
          {facts.map((row) => (
            <div key={row.label} className="col-span-2 grid grid-cols-subgrid items-baseline">
              <dt className="text-muted">{row.label}</dt>
              <dd className="min-w-0 break-words">{row.value}</dd>
            </div>
          ))}
        </dl>
        <TextField
          fullWidth
          isDisabled={send.isPending}
          name="body"
          value={body}
          isInvalid={form.fieldMessage("body") !== undefined}
          onChange={(value) => form.bind("body", setBody).onChange(value)}
        >
          <Label>{t("log.report.comment")}</Label>
          <TextArea rows={4} maxLength={MAX * 2} data-testid="report-body" />
          <Description className={length > MAX ? "text-danger-soft-foreground" : undefined}>{t("log.report.counter", {count: f.number(length), max: f.number(MAX)})}</Description>
          <FieldError>{form.fieldMessage("body")}</FieldError>
        </TextField>
        <FormError error={form.formError} form={form} onRetry={() => void submit()} />
        <div className="flex items-center justify-end gap-2">
          <Button variant="tertiary" isDisabled={send.isPending} onPress={close}>
            {c("cancel")}
          </Button>
          <SubmitButton isPending={send.isPending} retryIn={form.retryIn}>
            {t("log.report.send")}
          </SubmitButton>
        </div>
      </AuthForm>
    </DialogFrame>
  );
}

