"use client";

import {assetPath} from "@ctrlz/api-client/hooks/blockPage.ts";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import type {PageDraft} from "./blockPageModel.ts";

// A drawing of the block page as the draft would show it (P4b 10.4, 14.2): the logo or the Ctrl Z name, the title, the message, the blocked name
// and the action of the mode. It is not the page the node serves, which is a document of its own with a system font; it shows the same parts in
// the same order, so a person sees what each field does. The logo is read from the panel's own `/api/v1/assets/<id>`, the image the upload
// made, so the preview never loads anything from another place.

export function BlockPagePreview({draft}: {draft: PageDraft}) {
  const t = useTranslations("rules");
  const title = draft.title.trim() || t("options.blockPage.preview.defaultTitle");
  const message = draft.message.trim() || t("options.blockPage.preview.defaultMessage");
  return (
    <figure data-testid="block-page-preview" aria-label={t("options.blockPage.preview.label")} className="m-0 flex flex-col gap-2">
      <figcaption className="text-muted text-xs font-medium">{t("options.blockPage.preview.label")}</figcaption>
      <div className="border-separator bg-background flex min-h-56 flex-col items-center justify-center gap-3 rounded-(--radius-box) border px-4 py-6 text-center">
        {draft.logo !== "" ? (
          // eslint-disable-next-line @next/next/no-img-element -- a same-origin image the person uploaded, at its own size
          <img src={assetPath(draft.logo)} alt={t("options.blockPage.logo.alt")} className="max-h-16 max-w-40 object-contain" data-testid="preview-logo" />
        ) : (
          <span className="text-muted text-sm font-semibold" data-testid="preview-brand">
            {t("options.blockPage.preview.brand")}
          </span>
        )}
        <h4 className="text-foreground text-base font-semibold [overflow-wrap:anywhere]" data-testid="preview-title">
          {title}
        </h4>
        <p className="text-muted max-w-prose text-sm whitespace-pre-line [overflow-wrap:anywhere]" data-testid="preview-message">
          {message}
        </p>
        <Tech className="bg-default text-foreground rounded-full px-3 py-1 text-xs" data-testid="preview-name">
          {t("options.blockPage.preview.name")}
        </Tech>
        {draft.mode === "default" ? (
          <span className="bg-accent text-accent-foreground rounded-(--radius-field) px-4 py-2 text-sm font-medium" data-testid="preview-action">
            {t("options.blockPage.preview.form")}
          </span>
        ) : null}
        {draft.mode === "custom" ? (
          <span className="bg-accent text-accent-foreground rounded-(--radius-field) px-4 py-2 text-sm font-medium" data-testid="preview-action">
            {t("options.blockPage.preview.link")}
          </span>
        ) : null}
      </div>
    </figure>
  );
}
