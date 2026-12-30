"use client";

import {hasCode} from "@ctrlz/api-client/errors.ts";
import {meQueryOptions} from "@ctrlz/api-client/hooks/me.ts";
import {leaveDeletedAccount, type Me} from "@ctrlz/api-client/session.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Description, Label, Radio, RadioGroup} from "@heroui/react";
import {useQuery, useQueryClient} from "@tanstack/react-query";
import {useLocale, useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {useRecoverable} from "../auth/ReauthDialog.tsx";
import {DialogFrame} from "../dialog/DialogFrame.tsx";
import {AuthForm} from "../forms/AuthForm.tsx";
import {FormError, OfflineNotice} from "../forms/FormError.tsx";
import {hasInvisiblePassword} from "../forms/invisible.ts";
import {OTP_LENGTH, OtpField} from "../forms/OtpField.tsx";
import {PasswordField} from "../forms/PasswordField.tsx";
import {PhoneField} from "../forms/PhoneField.tsx";
import {useApiForm} from "../forms/useApiForm.ts";
import {useOnlineStatus} from "../forms/useOnlineStatus.ts";
import {accountApi} from "./accountApi.ts";
import {deleteNeeds} from "./dataModel.ts";

// P5 7.4 and 8.8 (T-314): Delete Account. The number is typed again (the server compares it with the account's), the password when the account
// has one and an authenticator code when TOTP is on, and the person chooses what happens to the statistics. The call needs the reauth window
// as well: `useRecoverable` opens the reauth dialog and repeats it once. A wrong number, password or code is the one `invalid_credentials`,
// which the server does not split, so the form does not either. `account_held` (an administrator's hold) tells the person to contact
// support. When the call answers, the server has ended every session and cleared the cookie, so the page leaves for the login page.
//
// The dialog names the day until which an administrator can bring the account back (P7 5.11). The server counts it, since a device clock a month
// off would promise a day that is not true, and it is asked again when the dialog opens, because the page behind it may be hours old. The
// deletion runs a moment after that read, so the real end is never earlier than the one shown.

type Choice = "delete" | "keep";

export function DeleteAccountDialog({me, onClose}: {me: Me; onClose: () => void}) {
  const t = useTranslations("account");
  const a = useTranslations("auth");
  const c = useTranslations("common");
  const locale = useLocale();
  const queryClient = useQueryClient();
  const recover = useRecoverable();
  const online = useOnlineStatus();
  const needs = deleteNeeds(me);
  const format = useAppFormat();
  const latest = useQuery({...meQueryOptions(), refetchOnMount: "always"});
  const date = format.dateTime((latest.data ?? me).tenant.delete_undo_until);
  const form = useApiForm({focus: "phone"});
  const [phone, setPhone] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [choice, setChoice] = useState<Choice>("delete");
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const done = useRef(false);

  async function submit(codeOverride?: string) {
    if (busy.current || form.blocked) return;
    const code = codeOverride ?? totp;
    if (!phone.trim()) return form.setFieldError("phone", a("fields.phone.required"));
    if (needs.password) {
      if (!password) return form.setFieldError("password", a("fields.password.required"));
      if (hasInvisiblePassword(password)) return form.setFieldError("password", a("fields.password.invisible"));
    }
    if (needs.totp && code.length !== OTP_LENGTH) return form.setFieldError("code", a("fields.totp.required"));
    busy.current = true;
    setPending(true);
    form.clear();
    try {
      await recover(() =>
        accountApi.deleteAccount({
          phone,
          keep_analytics: choice === "keep",
          ...(needs.password ? {password} : {}),
          ...(needs.totp ? {totp_code: code} : {}),
        }),
      );
      done.current = true;
      // The server ended this session and cleared the cookie with the answer: leave the way a logout does, and tell the other tabs.
      leaveDeletedAccount({queryClient, locale});
    } catch (error) {
      if (hasCode(error, "totp_step_reused")) {
        setTotp("");
        form.fail(error, {field: "code"});
      } else {
        if (hasCode(error, "invalid_credentials")) {
          setPassword("");
          setTotp("");
        }
        form.fail(error);
      }
    } finally {
      if (!done.current) {
        busy.current = false;
        setPending(false);
      }
    }
  }

  const ready = phone.trim() !== "" && (!needs.password || password !== "") && (!needs.totp || totp.length === OTP_LENGTH);

  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      isLocked={pending}
      isDirty={phone !== "" || password !== "" || totp !== ""}
      title={t("delete.title")}
      footer={
        <>
          <Button variant="tertiary" isDisabled={pending} onPress={onClose}>
            {c("cancel")}
          </Button>
          <Button variant="danger" isPending={pending} isDisabled={!online || !ready || form.retryIn > 0} onPress={() => void submit()}>
            {t("delete.submit")}
          </Button>
        </>
      }
    >
      <AuthForm form={form} onSubmit={() => void submit()}>
        <div className="flex items-start gap-3">
          <span aria-hidden="true" className="bg-danger-soft text-danger-soft-foreground grid size-10 shrink-0 place-items-center rounded-full">
            <Icon name="warning" className="size-5" />
          </span>
          <p className="text-sm">{t("delete.text", {date})}</p>
        </div>
        <PhoneField
          label={t("delete.phoneLabel")}
          description={t("delete.phoneHint")}
          value={phone}
          {...form.bind("phone", setPhone)}
          isDisabled={pending}
        />
        {needs.password ? (
          <PasswordField name="password" autoComplete="current-password" value={password} {...form.bind("password", setPassword)} isDisabled={pending} />
        ) : null}
        {needs.totp ? (
          <OtpField
            name="totp_code"
            label={a("fields.totp.label")}
            value={totp}
            onChange={form.bind("code", setTotp).onChange}
            // No submit on the sixth digit: this is the one call that cannot be taken back, and the choice below is still to be read.
            onComplete={() => undefined}
            isDisabled={pending}
            errorMessage={form.fieldMessage("code")}
          />
        ) : null}
        <RadioGroup name="keep" value={choice} isDisabled={pending} onChange={(next) => setChoice(next === "keep" ? "keep" : "delete")}>
          <Label>{t("delete.choice.label")}</Label>
          {(["delete", "keep"] as const).map((key) => (
            <Radio key={key} value={key}>
              <Radio.Control>
                <Radio.Indicator />
              </Radio.Control>
              <Radio.Content>
                <Label>{t(`delete.choice.${key}.title`)}</Label>
                <Description>{t(`delete.choice.${key}.text`, {date})}</Description>
              </Radio.Content>
            </Radio>
          ))}
        </RadioGroup>
        <FormError error={form.formError} form={form} onRetry={() => void submit()} />
        <OfflineNotice />
      </AuthForm>
    </DialogFrame>
  );
}
