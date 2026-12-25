"use client";

import {Button, Modal} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState, type ReactNode} from "react";

import {PrimaryButton} from "../forms/PrimaryButton.tsx";
import {ConfirmFrame} from "./ConfirmFrame.tsx";

// The standard frame of spec 9 (WF: centred, about 440px wide, the page dimmed behind it, a titled
// header, and a footer that stays while a tall body scrolls inside). `UrlModal` binds it to a URL
// parameter. A dialog that holds a secret (a TOTP secret, recovery codes, a one-time password, a
// reauth step) uses this one directly with its own state, so nothing of it reaches the address bar.
//
// `Modal.Container scroll="inside"` is what keeps the footer fixed; `Modal.Backdrop variant="opaque"`
// is the dimmed page of T-486. A Modal needs no trigger when it is controlled. Sheets are not used
// for dialogs in P1 because the wireframes centre them at every width.

export type DialogFrameProps = {
  isOpen: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  /** Buttons. Without any, the frame has no footer. */
  footer?: ReactNode;
  /** Escape and a click outside close it. Turn off for a step the user must finish or cancel on purpose. */
  isDismissable?: boolean;
  /**
   * A call is in flight whose answer the dialog must show (a one-time secret comes back in it). Escape, a click
   * outside and the close button are all off until it ends, so the dialog cannot be gone when the answer arrives
   * (wp9-r1-2). Cancel buttons inside the body are the caller's to disable.
   */
  isLocked?: boolean;
  /**
   * The form holds something typed that is not saved. Escape, a click outside and the close button then ask before they
   * throw it away; the form's own Cancel button is a decision and closes at once. Leave it off for a dialog that holds nothing.
   */
  isDirty?: boolean;
  className?: string;
};

export function DialogFrame({isOpen, onClose, title, children, footer, isDismissable = true, isLocked = false, isDirty = false, className}: DialogFrameProps) {
  const c = useTranslations("common");
  const [asking, setAsking] = useState(false);
  const dismissable = isDismissable && !isLocked;
  // The question belongs to one opening of the dialog and to a form that still holds something. The dialog can close
  // under it with no click of ours (browser Back takes the URL parameter away) or be locked by a call that starts, and
  // then a leftover question would hang over the bare page, and its Discard would call `onClose` of a dialog that is
  // not open, which for a URL dialog goes back in the history a second time (I6-r1-1, I6-r1-4). The effect forgets
  // the question while rendering (the way PemField drops its reveal), because react-hooks/set-state-in-effect refuses
  // a setState in an effect body; `ask` below also keeps it from showing in the render that still holds the stale value.
  if (asking && !(isOpen && isDirty && !isLocked)) setAsking(false);
  const ask = asking && isOpen && isDirty && !isLocked;
  return (
    <>
      <Modal.Backdrop
        isOpen={isOpen}
        onOpenChange={(open) => {
          if (open || isLocked) return;
          if (isDirty) setAsking(true);
          else onClose();
        }}
        variant="opaque"
        isDismissable={dismissable}
        isKeyboardDismissDisabled={!dismissable}
      >
        {/* A phone has the toast at the foot of the page, over the dialog's footer: the dialog leaves it room (scr-m-4). */}
        <Modal.Container placement="center" scroll="inside" className="max-sm:pb-28">
          <Modal.Dialog className={["sm:max-w-[440px]", className ?? ""].filter(Boolean).join(" ")}>
            {isLocked ? null : <Modal.CloseTrigger aria-label={c("close")} />}
            <Modal.Header>
              <Modal.Heading>{title}</Modal.Heading>
            </Modal.Header>
            <Modal.Body>{children}</Modal.Body>
            {footer ? <Modal.Footer>{footer}</Modal.Footer> : null}
          </Modal.Dialog>
        </Modal.Container>
      </Modal.Backdrop>
      <ConfirmFrame
        isOpen={ask}
        onOpenChange={setAsking}
        status="warning"
        title={c("discard.title")}
        footer={
          <>
            <Button
              variant="tertiary"
              onPress={() => {
                setAsking(false);
                onClose();
              }}
            >
              {c("discard.discard")}
            </Button>
            <PrimaryButton slot="close">{c("discard.keep")}</PrimaryButton>
          </>
        }
      >
        <p>{c("discard.text")}</p>
      </ConfirmFrame>
    </>
  );
}
