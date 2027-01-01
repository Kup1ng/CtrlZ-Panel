"use client";

import {assetPath} from "@ctrlz/api-client/hooks/blockPage.ts";
import {Label, TextArea, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import type {PageDraft} from "./blockPageModel.ts";

// A drawing of the block page as the draft would show it (P4b 10.4, 14.2): the logo, the title, the message, the blocked name under its label,
// the message box and button or the link of the mode, and the Ctrl Z name below when there is no logo. It is not the page the node serves, which
// is a document of its own with a system font; it shows the same parts in the same order, so a person sees what each field does.
//
// The texts of `options.blockPage.preview.*` are a copy of the node's: `textFA` and `textEN` in `internal/blockpage/page.go` of the Node
// repository (Ctrl Z Node), which also holds the order (`pageTmpl`). A change there is made here too; BlockPagePreview.test.tsx pins the copy.
// The logo is read from the panel's own `/api/v1/assets/<id>`, the image the upload made, so the preview never loads anything from another place.

export function BlockPagePreview({draft}: {draft: PageDraft}) {
  const t = useTranslations("rules");
  const title = draft.title.trim() || t("options.blockPage.preview.defaultTitle");
  const message = draft.message.trim() || t("options.blockPage.preview.defaultMessage");
  return (
    <figure data-testid="block-page-preview" aria-label={t("options.blockPage.preview.label")} className="m-0 flex flex-col gap-2">
      <figcaption className="text-muted text-xs font-medium">{t("options.blockPage.preview.label")}</figcaption>
      <div className="border-separator bg-background flex min-h-56 flex-col items-center justify-center gap-3 rounded-(--radius-box) border px-4 py-6 text-center">
        {draft.logo !== "" ? (
          <img src={assetPath(draft.logo)} alt={t("options.blockPage.logo.alt")} className="max-h-16 max-w-40 object-contain" data-testid="preview-logo" />
        ) : null}
        <h4 className="text-foreground text-base font-semibold [overflow-wrap:anywhere]" data-testid="preview-title">
          {title}
        </h4>
        <p className="text-muted max-w-prose text-sm whitespace-pre-line [overflow-wrap:anywhere]" data-testid="preview-message">
          {message}
        </p>
        <div className="flex max-w-full flex-col items-center gap-1">
          <span className="text-muted text-xs" data-testid="preview-name-label">
            {t("options.blockPage.preview.nameLabel")}
          </span>
          <Tech className="bg-default text-foreground rounded-full px-3 py-1 text-xs" data-testid="preview-name">
            {t("options.blockPage.preview.name")}
          </Tech>
        </div>
        {draft.mode === "default" ? (
          <>
            {/* The visitor writes here on the real page; in the drawing it takes nothing. */}
            <TextField isDisabled variant="secondary" fullWidth className="max-w-sm text-start" data-testid="preview-reply">
              <Label>{t("options.blockPage.preview.messageLabel")}</Label>
              <TextArea rows={3} />
            </TextField>
            <span className="bg-accent text-accent-foreground rounded-(--radius-field) px-4 py-2 text-sm font-medium" data-testid="preview-action">
              {t("options.blockPage.preview.form")}
            </span>
          </>
        ) : null}
        {draft.mode === "custom" ? (
          <span className="bg-accent text-accent-foreground rounded-(--radius-field) px-4 py-2 text-sm font-medium" data-testid="preview-action">
            {t("options.blockPage.preview.link")}
          </span>
        ) : null}
        {draft.logo === "" ? (
          <span className="text-muted text-xs font-semibold" data-testid="preview-brand">
            {t("options.blockPage.preview.brand")}
          </span>
        ) : null}
      </div>
    </figure>
  );
}
