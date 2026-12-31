"use client";

import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useId, useRef, useState, type ReactNode} from "react";

import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {useCheckedWrite} from "./useCheckedWrite.ts";

// A dialog with fields and a Save, for the P7 forms (a plan, an announcement, the maintenance banner). The write goes through `useCheckedWrite().send`, so the fresh
// code is asked and the call is repeated once (every one of these routes is `admin-fresh`), and a refusal reads in the dialog in the words of its code. The caller mounts
// it only while it is open, so every opening starts from the caller's initial state. Enter in a field submits, as the footer button does (`form` names the form).

export function FormDialog({
  onClose,
  title,
  children,
  confirmLabel,
  run,
  onDone,
  isDirty = false,
  isDisabled = false,
  testId,
}: {
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  confirmLabel: string;
  run: () => Promise<unknown>;
  onDone?: () => void;
  /** Something typed that would be lost: Escape and a click outside ask first. */
  isDirty?: boolean;
  /** The form knows the call would be refused. */
  isDisabled?: boolean;
  testId?: string;
}) {
  const c = useTranslations("common");
  const errorText = useErrorText();
  const {send} = useCheckedWrite();
  const formId = useId();
  const [error, setError] = useState<unknown>(null);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);

  async function submit() {
    if (busy.current || isDisabled) return;
    busy.current = true;
    setPending(true);
    setError(null);
    try {
      await send(run);
      onDone?.();
      onClose();
    } catch (failure) {
      if (!isHandledError(failure)) setError(failure);
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      title={title}
      isLocked={pending}
      isDirty={isDirty}
      footer={
        <>
          <Button variant="tertiary" isDisabled={pending} onPress={onClose}>
            {c("cancel")}
          </Button>
          <PrimaryButton type="submit" form={formId} isPending={pending} isDisabled={isDisabled} data-testid={testId}>
            {confirmLabel}
          </PrimaryButton>
        </>
      }
    >
      <form
        id={formId}
        className="flex flex-col gap-4"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        {children}
        {error ? (
          <p role="alert" className="text-sm text-(--danger-text)" data-testid="form-error">
            {errorText(error)}
          </p>
        ) : null}
      </form>
    </DialogFrame>
  );
}
