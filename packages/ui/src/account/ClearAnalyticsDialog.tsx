"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Checkbox, toast} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {useRecoverable} from "../auth/ReauthDialog.tsx";
import {DialogFrame} from "../dialog/DialogFrame.tsx";
import {AuthForm} from "../forms/AuthForm.tsx";
import {FormError} from "../forms/FormError.tsx";
import {useApiForm} from "../forms/useApiForm.ts";
import {useOnlineStatus} from "../forms/useOnlineStatus.ts";
import {accountApi} from "./accountApi.ts";

// P5 7.2 and 8.8 (T-313): Clear Analytics for the whole account (the Account page) or for one Endpoint (its edit dialog). One tick, then the
// reauth window: a call that meets `reauth_required` opens the reauth dialog and is repeated once, so a stolen session cannot erase its own
// trace. The dialog is mounted only while it is open, so it always starts with the box clear. The Activity Log's Clear is the same route
// and uses this dialog too, with the Endpoint its filter names.

export function ClearAnalyticsDialog({onClose, endpoint, onCleared}: {onClose: () => void; /** The Endpoint to clear; without it, the account. */ endpoint?: {id: string; name: string}; /** Told after the server has cleared, for rows a page holds outside the query cache. */ onCleared?: () => void}) {
  const t = useTranslations("account");
  const a = useTranslations("analytics");
  const c = useTranslations("common");
  const queryClient = useQueryClient();
  const recover = useRecoverable();
  const online = useOnlineStatus();
  const form = useApiForm();
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);

  async function submit() {
    if (busy.current || form.blocked || !confirmed) return;
    busy.current = true;
    setPending(true);
    form.clear();
    try {
      await recover(() => (endpoint ? accountApi.clearEndpointAnalytics(endpoint.id) : accountApi.clearAnalytics()));
      toast.success(a("cleared"));
      onCleared?.();
      // Whatever a Statistics or Activity Log page holds is gone from the server's view from this moment.
      void queryClient.invalidateQueries({queryKey: ["analytics"]});
      onClose();
    } catch (error) {
      form.fail(error);
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      isLocked={pending}
      title={endpoint ? t("clear.endpointTitle", {name: endpoint.name}) : t("clear.title")}
      footer={
        <>
          <Button variant="tertiary" isDisabled={pending} onPress={onClose}>
            {c("cancel")}
          </Button>
          <Button variant="danger" isPending={pending} isDisabled={!online || !confirmed || form.retryIn > 0} onPress={() => void submit()}>
            {t("clear.submit")}
          </Button>
        </>
      }
    >
      <AuthForm form={form} onSubmit={() => void submit()}>
        <div className="flex items-start gap-3">
          <span aria-hidden="true" className="bg-danger-soft text-danger-soft-foreground grid size-10 shrink-0 place-items-center rounded-full">
            <Icon name="warning" className="size-5" />
          </span>
          <p className="text-sm">{endpoint ? t("clear.endpointText", {name: endpoint.name}) : t("clear.text")}</p>
        </div>
        <Checkbox name="confirm-clear" isSelected={confirmed} isDisabled={pending} onChange={setConfirmed}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            <span className="text-sm">{t("clear.confirm")}</span>
          </Checkbox.Content>
        </Checkbox>
        <FormError error={form.formError} form={form} onRetry={() => void submit()} />
      </AuthForm>
    </DialogFrame>
  );
}
