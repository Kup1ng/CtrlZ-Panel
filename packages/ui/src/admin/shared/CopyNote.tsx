"use client";

import {useTranslations} from "next-intl";

// The warning under a value that is copied once (a one-time password, a link, a TOTP secret). The two sentences that matter come first and stay
// on screen; the detail about a refusing browser and the clipboard history of the system is a disclosure, because it was read once and then
// competed with the warning above it.

export function CopyNote() {
  const t = useTranslations("admin");
  return (
    <div className="flex flex-col gap-1">
      <p className="text-muted text-xs" data-testid="copy-note">
        {t("copyNote")}
      </p>
      <details className="text-muted text-xs" data-testid="copy-note-more">
        <summary className="focus-visible:outline-focus w-fit cursor-pointer underline underline-offset-2 focus-visible:outline-2">{t("copyMore.label")}</summary>
        <p className="mt-1">{t("copyMore.text")}</p>
      </details>
    </div>
  );
}
