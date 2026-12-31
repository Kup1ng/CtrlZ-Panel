"use client";

import {Button, Description, FieldError, Input, Label, Radio, RadioGroup, TextField} from "@heroui/react";
import {hasCode, isApiError} from "@ctrlz/api-client/errors.ts";
import {newIdempotencyKey} from "@ctrlz/api-client/hooks/support.ts";
import {useCreateFolder, useDeleteFolder, useUploadFolderRules, type BatchResult} from "@ctrlz/api-client/hooks/rules.ts";
import {sessionGuard} from "@ctrlz/api-client/sessionEnd.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {usePathname} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";
import {useCallback, useEffect, useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {CapacityNotice} from "../../feedback/CapacityNotice.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {useScreenFieldText} from "../../feedback/useScreenFieldText.ts";
import {cleanProse, nameLength} from "../../forms/invisible.ts";
import {resultLines} from "../../jobs/jobModel.ts";
import {followJob} from "../followedJob.ts";
import {JobRunningNotice} from "../JobRunningNotice.tsx";
import {toBase64, UPLOAD_MAX_BYTES} from "./rulesModel.ts";
import {folderToRemove, uploadFailed, uploadFilled, uploadSent, type UploadProgress} from "./uploadCleanup.ts";
import {useFormErrorText} from "./useFormErrorText.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";

// Spec p2 9.6, 6.3 (T-188, T-195): Upload Folder, `ruleDialog=upload` on the folder page. The file and the mode (`new_only` by default, which
// adds what is new, or `upsert`, which also updates what is there; neither deletes), then the counts. A file of more than 1,000 rules is a job:
// this dialog closes and the follower of the shell (`followedJob.ts`) shows it (T-401-screens-3). While an earlier large job runs the file is
// not sent: the dialog stays with it and says so (T-401-screens-2). A refused file names the places in it that are wrong, by pointer, in `Tech`.
//
// The file is read in the browser and sent as base64 in the request body. It is the person's own file and nothing about it is kept.

export type UploadDialogProps = {
  isOpen: boolean;
  onClose: () => void;
  profileId: string;
  /** The folder to merge into, or `null` from the top of the Rules tab: the folder is then made from the file, with the name asked for in the dialog. */
  folderId: string | null;
  folderName?: string;
};

/** The name of a folder is at most this many code points (`FolderCreate`). */
const FOLDER_NAME_MAX = 31;

/** A folder name from a file name: without the extension, cleaned, cut to the limit by code points. */
export function folderNameOf(fileName: string): string {
  return Array.from(cleanProse(fileName.replace(/\.[^.]*$/u, ""))).slice(0, FOLDER_NAME_MAX).join("");
}

export function UploadDialog({isOpen, ...rest}: UploadDialogProps) {
  return isOpen ? <UploadForm {...rest} /> : null;
}

function UploadForm({onClose, profileId, folderId, folderName = ""}: Omit<UploadDialogProps, "isOpen">) {
  const t = useTranslations("rules");
  const j = useTranslations("jobs");
  const c = useTranslations("common");
  const format = useAppFormat();
  const errorText = useFormErrorText();
  const fieldText = useScreenFieldText();
  const upload = useUploadFolderRules();
  const createFolder = useCreateFolder();
  const deleteFolder = useDeleteFolder();
  const pathname = usePathname();
  // From the top of the Rules tab the folder does not exist yet: it is made when the file is sent, and kept in `made` so a retry after a refused
  // file uses it and does not make another. A folder that was made and then got nothing is taken away again when the dialog goes away, by Cancel,
  // Done, Escape or the browser's Back alike (the unmount below), and only when the server refused the file: after an answer that was lost the
  // rules may be in the folder, and `ambiguous` keeps it (PF-r1-2).
  const fromFile = folderId === null;
  const progress = useRef<UploadProgress>({made: null, filled: false, ambiguous: false});
  // Set when the dialog is unmounted, for a folder that is still being made then.
  const gone = useRef(false);
  const [nameLocked, setNameLocked] = useState(false);
  const [name, setName] = useState("");
  const [nameTouched, setNameTouched] = useState(false);
  const [nameError, setNameError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  // One key for one file and one mode: a retry of the same request replays, and another file or mode is another request.
  const key = useRef<{for: string; value: string} | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<"new_only" | "upsert">("new_only");
  const [result, setResult] = useState<BatchResult | null>(null);
  const [refused, setRefused] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);

  const tooBig = file !== null && file.size > UPLOAD_MAX_BYTES;
  const empty = file !== null && file.size === 0;

  // The latest delete and ids, for the clean-up that runs when the component is gone.
  const latest = useRef({remove: deleteFolder.mutateAsync, profileId});
  // Written after each commit and not in the render body: a render that React throws away must not leave its values in the ref.
  useEffect(() => {
    latest.current = {remove: deleteFolder.mutateAsync, profileId};
  });
  // Reads refs only, so it is one function for the life of the dialog and the clean-up below can call it with no stale copy.
  const removeEmpty = useCallback(() => {
    const id = folderToRemove(progress.current);
    if (id === null) return;
    progress.current.made = null;
    void latest.current.remove({profileId: latest.current.profileId, folderId: id}).catch(() => undefined);
  }, []);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
      removeEmpty();
    };
  }, [removeEmpty]);

  const close = () => {
    removeEmpty();
    onClose();
  };

  const send = async () => {
    if (!file) return;
    setError(null);
    setRefused(false);
    // An answer that comes after the session ended is not the present person's: no job is followed (S1-r3-5).
    const alive = sessionGuard();
    const newName = cleanProse(name);
    if (fromFile && newName === "") return setNameError(fieldText("required", "name"));
    if (fromFile && nameLength(newName) > FOLDER_NAME_MAX) return setNameError(fieldText("too_long", "name"));
    setNameError(null);
    setSaving(true);
    let before: boolean | null = null;
    try {
      if (fromFile && progress.current.made === null) progress.current.made = (await createFolder.mutateAsync({profileId, name: newName, kind: "standard"})).id;
      const target = fromFile ? progress.current.made! : folderId;
      // The dialog went away while the folder was being made: take the empty folder away and send nothing.
      if (gone.current) return removeEmpty();
      // The folder has the name asked for the first time, so a later edit of the field would be ignored: the field is locked from here on.
      if (fromFile) setNameLocked(true);
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (gone.current) return removeEmpty();
      const id = `${target}:${file.name}:${file.size}:${file.lastModified}:${mode}`;
      if (key.current?.for !== id) key.current = {for: id, value: newIdempotencyKey()};
      before = uploadSent(progress.current);
      const answer = await upload.mutateAsync({profileId, folderId: target, document: toBase64(bytes), mode, key: key.current.value});
      if (answer.kind !== "job") {
        uploadFilled(progress.current);
        return setResult(answer.data);
      }
      // An accepted job has written nothing yet. The dialog leaves the folder (the doubt of `uploadSent` stands), and the follower takes it
      // away if the job fails.
      if (!alive()) return;
      // Followed also when the dialog went away while the file was in flight (the job was accepted), but then without opening its own.
      followJob({jobId: answer.job.id, kind: "upload", action: {do: "upload", ...(fromFile ? {made: {profileId, folderId: target}} : {folder: folderName})}}, pathname, {open: !gone.current});
      if (!gone.current) close();
    } catch (e) {
      // Sticky: once an attempt ended with no answer, a later refusal (job_running for the job that attempt started) must not clear the doubt.
      if (before !== null) uploadFailed(progress.current, before, e);
      // The dialog went away while the request was in flight, so the unmount clean-up ran with the doubt still set and kept the folder. The refusal
      // that came after it clears the doubt, and nothing else will remove the empty folder (PF-r3-1).
      if (gone.current) removeEmpty();
      if (hasCode(e, "job_running")) setRefused(true);
      else setError(e);
    } finally {
      setSaving(false);
    }
  };

  const title = fromFile ? t("upload.titleNew") : t("upload.title", {name: folderName});

  const lines = result ? resultLines(result) : [];
  const fields = isApiError(error) ? (error.fields ?? []).slice(0, 100) : [];

  return (
    <DialogFrame
      isOpen
      onClose={close}
      isLocked={saving}
      isDirty={!result && (file !== null || name !== "")}
      title={title}
      footer={
        result ? (
          <PrimaryButton onPress={close}>
            {c("done")}
          </PrimaryButton>
        ) : (
          <>
            <Button variant="tertiary" isDisabled={saving} onPress={close}>
              {c("cancel")}
            </Button>
            <PrimaryButton isPending={saving} isDisabled={saving || file === null || tooBig || empty} onPress={() => void send()}>
              {t("upload.do")}
            </PrimaryButton>
          </>
        )
      }
    >
      {result ? (
        <div className="flex flex-col gap-2" role="status">
          <p className="flex items-center gap-2 text-sm font-medium">
            <Icon name="check" className="size-4" />
            {t("upload.done")}
          </p>
          {lines.length === 0 ? (
            <p className="text-muted text-sm">{j("result.none")}</p>
          ) : (
            <ul className="flex flex-col gap-1 text-sm">
              {lines.map(({key: k, count}) => (
                <li key={k} className="flex items-start gap-2">
                  <Icon name={k === "flagged" || k === "conflict" ? "warning" : "check"} className="mt-0.5 size-4 shrink-0" />
                  <span>{j(`result.${k}`, {count})}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          <p className="text-muted text-xs">{t("upload.help")}</p>
          <div className="flex flex-col gap-2">
            <input
              ref={input}
              type="file"
              accept=".json,application/json"
              className="sr-only"
              tabIndex={-1}
              aria-hidden="true"
              onChange={(event) => {
                const next = event.target.files?.[0] ?? null;
                setFile(next);
                setError(null);
                setRefused(false);
                // The folder is named after the file until the person writes a name of their own.
                if (fromFile && next && !nameTouched) setName(folderNameOf(next.name));
              }}
            />
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="secondary" isDisabled={saving} aria-label={fromFile ? t("upload.chooseNew") : t("upload.choose", {name: folderName})} onPress={() => input.current?.click()}>
                <Icon name="upload" className="size-4" />
                {file ? t("upload.change") : t("upload.pick")}
              </Button>
              {file ? (
                <span className="min-w-0 truncate text-sm">
                  <Tech mono={false}>{file.name}</Tech> <span className="text-muted">({t("upload.size", {size: format.number(Math.max(1, Math.round(file.size / 1024)))})})</span>
                </span>
              ) : (
                <span className="text-muted text-sm">{t("upload.none")}</span>
              )}
            </div>
            {tooBig ? <p className="text-xs text-(--danger-text)">{t("upload.tooBig", {max: format.number(UPLOAD_MAX_BYTES / (1024 * 1024))})}</p> : null}
            {empty ? <p className="text-xs text-(--danger-text)">{t("upload.empty")}</p> : null}
          </div>

          {fromFile ? (
            <TextField
              name="folder-name"
              variant="secondary"
              fullWidth
              autoComplete="off"
              isDisabled={saving || nameLocked}
              isInvalid={nameError !== null}
              value={name}
              onChange={(value) => {
                setName(value);
                setNameTouched(true);
                setNameError(null);
              }}
            >
              <Label>{t("upload.folderName")}</Label>
              <Input />
              <Description>{t("upload.folderNameHint", {max: FOLDER_NAME_MAX})}</Description>
              <FieldError>{nameError}</FieldError>
            </TextField>
          ) : null}

          <RadioGroup aria-label={t("upload.modeLabel")} value={mode} isDisabled={saving} onChange={(value) => setMode(value === "upsert" ? "upsert" : "new_only")} className="flex flex-col gap-1">
            <Radio value="new_only">
              <Radio.Content className="flex items-start gap-2 py-1">
                <Radio.Control>
                  <Radio.Indicator />
                </Radio.Control>
                <span className="flex flex-col">
                  <span className="text-sm">{t("upload.newOnly")}</span>
                  <span className="text-muted text-xs">{t("upload.newOnlyText")}</span>
                </span>
              </Radio.Content>
            </Radio>
            <Radio value="upsert">
              <Radio.Content className="flex items-start gap-2 py-1">
                <Radio.Control>
                  <Radio.Indicator />
                </Radio.Control>
                <span className="flex flex-col">
                  <span className="text-sm">{t("upload.upsert")}</span>
                  <span className="text-muted text-xs">{t("upload.upsertText")}</span>
                </span>
              </Radio.Content>
            </Radio>
          </RadioGroup>

          {refused ? (
            <JobRunningNotice
              onShow={() => {
                followJob({resume: true}, pathname);
                close();
              }}
            />
          ) : null}
          <CapacityNotice error={error} />
          {error ? <SectionError error={error} text={errorText(error)} /> : null}
          {fields.length > 0 ? (
            <ul aria-label={t("upload.problems")} className="text-muted flex max-h-40 flex-col gap-0.5 overflow-auto text-xs">
              {fields.map((f, i) => (
                <li key={`${f.name}-${i}`}>
                  <Tech>{f.name || "/"}</Tech> {fieldText(f.code)}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      )}
    </DialogFrame>
  );
}
