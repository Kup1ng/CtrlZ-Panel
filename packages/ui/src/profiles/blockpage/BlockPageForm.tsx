"use client";

import {assetPath, useSaveBlockPage, useUploadLogo, type BlockPage} from "@ctrlz/api-client/hooks/blockPage.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {DropZone} from "@heroui-pro/react";
import {Button, Description, FieldError, Input, Label, ListBox, Select, TextArea, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError} from "../../forms/FormError.tsx";
import {useApiForm} from "../../forms/useApiForm.ts";
import {InPlaceActions} from "../options/InPlaceActions.tsx";
import {toBase64} from "../profileList.ts";
import {BlockPagePreview} from "./BlockPagePreview.tsx";
import {
  LOGO_MAX_BYTES,
  MESSAGE_MAX,
  TITLE_MAX,
  UNBLOCK_MODES,
  draftOf,
  lengthOf,
  logoFileProblem,
  pageProblems,
  sameDraft,
  writeBody,
  type PageDraft,
  type UnblockMode,
} from "./blockPageModel.ts";

// The block page of a profile (WF "Profile Options": Branded opens its fields in place; P4b 14.2): a logo that is uploaded (the wireframe takes a
// URL, we take a file, and never a URL), a title, a message, Unblock Reporting with None, Default and Custom, a live preview and Save.
//
// The logo is uploaded when it is chosen (POST /assets), so the preview reads it from the panel's own address and the page names it by id when
// it is saved. An image that is never saved is swept a day later (P4b 11). PUT replaces the whole page, so every member is sent and an empty one clears.

// The names the API gives the fields (JSON pointers), as this form calls them.
// The empty field shows the scheme the link must start with: a Latin technical token in both languages, so it is no message.
const URL_HINT = "https://";
const RENAME = {"/title": "title", "/message": "message", "/unblock_url": "url", "/logo_asset_id": "logo"} as const;

export function BlockPageForm({profileId, page, readOnly}: {profileId: string; page: BlockPage | undefined; readOnly: boolean}) {
  const t = useTranslations("rules");
  const format = useAppFormat();
  const form = useApiForm({focus: undefined});
  const save = useSaveBlockPage(profileId);
  const upload = useUploadLogo();
  const stored = useMemo(() => draftOf(page), [page]);
  const [draft, setDraft] = useState<PageDraft>(stored);
  // The page was read again (a save, or a save in another tab): a draft that had no edits takes the new page, and one that has keeps
  // its edits. Set during render, as React asks for state that follows a prop, so the first paint after the change is already right.
  const [seen, setSeen] = useState<PageDraft>(stored);
  if (seen !== stored) {
    setSeen(stored);
    if (sameDraft(draft, seen) && !sameDraft(draft, stored)) setDraft(stored);
  }
  const [saved, setSaved] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [logoProblem, setLogoProblem] = useState<string | null>(null);
  const title = t("options.blockPage.title");
  const dirty = !sameDraft(draft, stored);
  const pending = save.isPending || uploading;

  function edit(change: Partial<PageDraft>) {
    setSaved(false);
    setDraft((d) => ({...d, ...change}));
  }

  async function pick(file: File | undefined) {
    if (!file || readOnly) return;
    setLogoProblem(null);
    form.clear();
    const problem = logoFileProblem(file);
    if (problem) return setLogoProblem(t(`options.blockPage.logo.${problem}`, {kb: format.number(LOGO_MAX_BYTES / 1024)}));
    setUploading(true);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const made = await upload.mutateAsync(toBase64(bytes));
      edit({logo: made.id});
    } catch (error) {
      // An unreadable file is the browser's; every other refusal is the API's (`asset_invalid`, `asset_limit`) and is worded under the logo.
      if (error instanceof DOMException) setLogoProblem(t("options.blockPage.logo.unreadable"));
      else form.fail(error, {field: "logo"});
    } finally {
      setUploading(false);
    }
  }

  async function submit() {
    if (pending || readOnly || form.blocked) return;
    const problems = pageProblems(draft);
    const names = ["title", "message", "url"] as const;
    const first = names.find((n) => problems[n] !== undefined);
    if (first) {
      for (const n of names) {
        const p = problems[n];
        if (p) form.setFieldError(n, t(`options.blockPage.problems.${p}`, {max: n === "title" ? TITLE_MAX : MESSAGE_MAX}));
      }
      return;
    }
    setSaved(false);
    form.clear();
    try {
      await save.mutateAsync(writeBody(draft));
      setSaved(true);
    } catch (error) {
      form.fail(error, {rename: RENAME});
    }
  }

  const field = (name: "title" | "message" | "url") => form.fieldMessage(name);
  const count = (text: string, max: number) => t("options.blockPage.fields.count", {count: format.number(lengthOf(text)), max: format.number(max)});

  return (
    <AuthForm form={form} onSubmit={() => void submit()}>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-3">
          <div className="flex flex-col gap-1.5" data-testid="block-page-logo">
            <span className="text-foreground text-sm font-medium">{t("options.blockPage.logo.label")}</span>
            {draft.logo !== "" ? (
              <div className="border-separator flex items-center gap-3 rounded-(--radius-field) border p-2">
                <img src={assetPath(draft.logo)} alt={t("options.blockPage.logo.current")} className="max-h-12 max-w-32 object-contain" />
                <Button size="sm" variant="tertiary" isDisabled={pending || readOnly} onPress={() => edit({logo: ""})}>
                  <Icon name="trash" className="size-4" />
                  {t("options.blockPage.logo.remove")}
                </Button>
              </div>
            ) : (
              <DropZone>
                <DropZone.Area
                  isDisabled={pending || readOnly}
                  onDrop={async (event) => {
                    for (const item of event.items) {
                      if (item.kind === "file") return void pick(await item.getFile());
                    }
                  }}
                >
                  <DropZone.Icon>
                    <Icon name="upload" className="size-6" />
                  </DropZone.Icon>
                  <DropZone.Label>{t("options.blockPage.logo.drop")}</DropZone.Label>
                  <DropZone.Description>{t("options.blockPage.logo.hint", {kb: format.number(LOGO_MAX_BYTES / 1024)})}</DropZone.Description>
                  <DropZone.Trigger>{t("options.blockPage.logo.choose")}</DropZone.Trigger>
                </DropZone.Area>
                <DropZone.Input aria-label={t("options.blockPage.logo.chooseAria")} accept="image/png,image/jpeg,image/webp" onSelect={(files) => void pick(files[0])} />
              </DropZone>
            )}
            {uploading ? (
              <p role="status" className="text-muted text-xs">
                {t("options.blockPage.logo.uploading")}
              </p>
            ) : null}
            {logoProblem || form.fieldMessage("logo") ? (
              <p role="alert" className="text-danger-soft-foreground text-xs" data-testid="block-page-logo-problem">
                {logoProblem ?? form.fieldMessage("logo")}
              </p>
            ) : null}
          </div>

          <TextField
            name="title"
            variant="secondary"
            fullWidth
            isDisabled={pending || readOnly}
            isInvalid={field("title") !== undefined}
            value={draft.title}
            onChange={(v) => form.bind("title", (x: string) => edit({title: x})).onChange(v)}
          >
            <Label>{t("options.blockPage.fields.title")}</Label>
            <Input autoComplete="off" placeholder={t("options.blockPage.fields.titlePlaceholder")} />
            <Description>{count(draft.title, TITLE_MAX)}</Description>
            <FieldError>{field("title")}</FieldError>
          </TextField>

          <TextField
            name="message"
            variant="secondary"
            fullWidth
            isDisabled={pending || readOnly}
            isInvalid={field("message") !== undefined}
            value={draft.message}
            onChange={(v) => form.bind("message", (x: string) => edit({message: x})).onChange(v)}
          >
            <Label>{t("options.blockPage.fields.message")}</Label>
            <TextArea rows={4} autoComplete="off" placeholder={t("options.blockPage.fields.messagePlaceholder")} />
            <Description>{count(draft.message, MESSAGE_MAX)}</Description>
            <FieldError>{field("message")}</FieldError>
          </TextField>

          <div className="flex flex-col gap-1.5">
            <Select
              aria-label={t("options.blockPage.unblock.label")}
              variant="secondary"
              isDisabled={pending || readOnly}
              value={draft.mode}
              onChange={(key) => typeof key === "string" && (UNBLOCK_MODES as readonly string[]).includes(key) && edit({mode: key as UnblockMode})}
              className="w-56"
            >
              <Label>{t("options.blockPage.unblock.label")}</Label>
              <Select.Trigger>
                <Select.Value />
                <Select.Indicator />
              </Select.Trigger>
              <Select.Popover>
                <ListBox aria-label={t("options.blockPage.unblock.group")}>
                  {UNBLOCK_MODES.map((mode) => (
                    <ListBox.Item key={mode} id={mode} textValue={t(`options.blockPage.unblock.${mode}`)}>
                      {t(`options.blockPage.unblock.${mode}`)}
                      <ListBox.ItemIndicator />
                    </ListBox.Item>
                  ))}
                </ListBox>
              </Select.Popover>
            </Select>
            <p className="text-muted text-xs" aria-live="polite" data-testid="block-page-unblock-text">
              {t(`options.blockPage.unblock.${draft.mode}Text`)}
            </p>
          </div>

          {draft.mode === "custom" ? (
            <TextField
              name="url"
              variant="secondary"
              fullWidth
              isDisabled={pending || readOnly}
              isInvalid={field("url") !== undefined}
              value={draft.url}
              onChange={(v) => form.bind("url", (x: string) => edit({url: x})).onChange(v)}
            >
              <Label>{t("options.blockPage.unblock.url")}</Label>
              <Input dir="ltr" type="url" inputMode="url" autoComplete="off" spellCheck={false} placeholder={URL_HINT} />
              <Description>{t("options.blockPage.unblock.urlHint")}</Description>
              <FieldError>{field("url")}</FieldError>
            </TextField>
          ) : null}
        </div>
        <BlockPagePreview draft={draft} />
      </div>
      <FormError error={form.formError} form={form} onRetry={() => void submit()} />
      <InPlaceActions
        subject={title}
        isPending={save.isPending}
        isDisabled={readOnly || uploading || (!dirty && saved)}
        retryIn={form.retryIn}
        onCancel={() => {
          setDraft(stored);
          setSaved(false);
          setLogoProblem(null);
          form.clear();
        }}
        extra={
          <span role="status" data-testid="block-page-saved" className="text-muted text-xs">
            {saved && !dirty ? t("options.blockPage.saved") : ""}
          </span>
        }
      />
    </AuthForm>
  );
}
