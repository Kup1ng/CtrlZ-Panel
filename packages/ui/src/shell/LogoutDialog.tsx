"use client";

import {Button, toast} from "@heroui/react";
import {errorMessageArgs, errorMessageKey} from "@ctrlz/api-client/errors.ts";
import {useAdminLogout} from "@ctrlz/api-client/admin/session.ts";
import {usePublicConfig} from "@ctrlz/api-client/hooks/config.ts";
import {useLogout} from "@ctrlz/api-client/hooks/me.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useLocale, useTranslations} from "next-intl";
import {useState} from "react";

import {ConfirmFrame} from "../dialog/ConfirmFrame.tsx";
import {useShellApp} from "./shellContext.tsx";

// T-109. Confirm, then end the session: POST /auth/logout, then logoutLocal() (spec 14.4). Every Log out of the product
// opens this one: the shell's sidebar and user menu, and the buttons of the pages outside the shell (change password,
// suspended, the admin setup). It reads the app from AppProviders, so it works on those pages as well.
//
// One component per app and not one that switches: the admin host serves no panel route, so a panel hook is not even mounted there.

type Props = {isOpen: boolean; onOpenChange: (open: boolean) => void};

export function LogoutDialog(props: Props) {
  return useShellApp() === "admin" ? <AdminLogoutDialog {...props} /> : <PanelLogoutDialog {...props} />;
}

function PanelLogoutDialog(props: Props) {
  const t = useTranslations("shell");
  const logout = useLogout(useLocale());
  // The words name what the person will sign in with, and with no SMS that is never a text message (p1-auth 12.5). Asked only once
  // the dialog is open.
  const smsOff = usePublicConfig({enabled: props.isOpen}).data?.sms_available === false;
  return <LogoutConfirm {...props} logout={logout} text={t(smsOff ? "logout.textNoSms" : "logout.text")} />;
}

// The admin's logout has no refresh and no channel.
function AdminLogoutDialog(props: Props) {
  const t = useTranslations("shell");
  const logout = useAdminLogout(useLocale());
  return <LogoutConfirm {...props} logout={logout} text={t("logout.textAdmin")} />;
}

function LogoutConfirm({isOpen, onOpenChange, logout, text}: Props & {logout: () => Promise<unknown>; text: string}) {
  const t = useTranslations("shell");
  const c = useTranslations("common");
  const e = useTranslations("errors");
  const [pending, setPending] = useState(false);

  return (
    <ConfirmFrame
      isOpen={isOpen}
      // The call is already running: closing the dialog now would show an untouched page that the logout then takes away (pg2-1-5).
      onOpenChange={(open) => {
        if (!open && pending) return;
        onOpenChange(open);
      }}
      status="warning"
      icon={<Icon name="logout" className="size-5" />}
      title={t("logout.title")}
      footer={
        <>
          <Button slot="close" variant="tertiary" isDisabled={pending}>
            {c("cancel")}
          </Button>
          <Button
            isPending={pending}
            variant="danger"
            onPress={async () => {
              setPending(true);
              try {
                await logout();
              } catch (error) {
                // The server did not end the session, so the page stays and says why.
                setPending(false);
                toast.danger(e(errorMessageKey(error), errorMessageArgs(error)));
              }
            }}
          >
            {t("logout.confirm")}
          </Button>
        </>
      }
    >
      <p>{text}</p>
    </ConfirmFrame>
  );
}
