"use client";

import {opsKeys, uploadCalls, useCurrentUpload} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {UPLOAD_MAX_BYTES, type BundleUpload} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, buttonVariants, Label, ProgressBar} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {CopyButton} from "../shared/CopyButton.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {errorKey, IMPORT_COMMAND, sizeParts, uploadFit} from "./opsParts.ts";
import {hashBlob} from "./sha256.ts";
import {matchesUpload, sendFile, uploadOutcome, type SendProgress} from "./uploadMachine.ts";

// p6-ops 10.2, "Upload" (`?dialog=bundleUpload`). Choose a file; the browser hashes it (SHA-256, in slices); it goes up in 1 MiB chunks with
// the progress by chunk; a lost connection or a lapsed fresh code ends the run and "Continue" goes on from the chunk the server holds; then
// "received, being checked" until the worker has taken the file, and the result in words. A file above 256 MiB is not sent: the page gives the
// copy and the host command instead (6.2 item 1). Closing the dialog aborts what is in flight and keeps the open upload on the server, which a
// later opening finds and continues when the same file is chosen. An opening that finds a file still being checked follows that row to its
// result, and one that finds the last upload refused says so: a refusal is written nowhere else the console reads. The URL holds the dialog and
// nothing else: no name, no hash.

export const BUNDLE_UPLOAD_DIALOG = "bundleUpload";

export function BundleUploadDialog() {
  const t = useTranslations("ops");
  const dialog = useUrlDialog("dialog");
  const open = dialog.value === BUNDLE_UPLOAD_DIALOG;
  return (
    <UrlModal dialog={dialog} isOpen={open} title={t("upload.title")} className="sm:max-w-xl">
      {open ? <UploadBody /> : null}
    </UrlModal>
  );
}

type Step = "choose" | "hashing" | "sending" | "paused" | "checking";

function UploadBody() {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const errorText = useErrorText();
  const queryClient = useQueryClient();
  const current = useCurrentUpload();
  const {send, pending} = useCheckedWrite();
  const input = useRef<HTMLInputElement>(null);
  const controller = useRef<AbortController | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [step, setStep] = useState<Step>("choose");
  const [hashed, setHashed] = useState(0);
  const [sent, setSent] = useState<SendProgress | null>(null);
  const [sha, setSha] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [mismatch, setMismatch] = useState(false);
  /** The id of the upload whose result this dialog waits for. */
  const [followed, setFollowed] = useState<string | null>(null);

  // Whatever is in flight stops when the dialog goes away; the open upload stays on the server for the next opening to continue.
  useEffect(() => () => controller.current?.abort(), []);

  const server = current.data ?? null;
  // A file that was still being checked when the dialog was last closed: go on waiting for it, or its result is lost with the row's state.
  if (step === "choose" && server?.state === "received") {
    setFollowed(server.id);
    setStep("checking");
  }
  const outcome = step === "checking" ? uploadOutcome(server, followed) : null;
  // The import moves the bundle rows and a class row: ask them again instead of leaving what the page behind the dialog held before it.
  useEffect(() => {
    if (outcome !== "taken" && outcome !== "failed") return;
    void queryClient.invalidateQueries({queryKey: opsKeys.bundlesAll});
    void queryClient.invalidateQueries({queryKey: opsKeys.updates});
  }, [outcome, queryClient]);
  const fit = file ? uploadFit(file.size) : null;
  const sizeLabel = (bytes: number): string => {
    const s = sizeParts(bytes);
    return `${format.number(s.value, {maximumFractionDigits: 1})} ${s.unit}`;
  };

  function reset() {
    controller.current?.abort();
    controller.current = null;
    setFile(null);
    setStep("choose");
    setHashed(0);
    setSent(null);
    setSha(null);
    setError(null);
    setMismatch(false);
    setFollowed(null);
    if (input.current) input.current.value = "";
  }

  async function begin(chosen: File) {
    setError(null);
    setMismatch(false);
    setStep("hashing");
    setHashed(0);
    controller.current?.abort();
    const abort = new AbortController();
    controller.current = abort;
    try {
      const digest = await hashBlob(chosen, {signal: abort.signal, onProgress: setHashed});
      setSha(digest);
      await upload(chosen, digest, abort);
    } catch (failure) {
      if (abort.signal.aborted) return;
      setError(failure);
      setStep("paused");
    }
  }

  /** One run: reads the server's row first, so a resumed upload goes on from the chunk the server holds, then sends and finishes. */
  async function upload(chosen: File, digest: string, abort: AbortController) {
    setStep("sending");
    setError(null);
    const row = await uploadCalls.current(abort.signal);
    let resume: BundleUpload | null = null;
    if (row && row.state === "open") {
      if (!matchesUpload(row, chosen.size, digest)) {
        // The admin's one open upload is another file's. It has to be cancelled first, and the page says so instead of doing it unasked.
        setMismatch(true);
        setStep("paused");
        return;
      }
      resume = row;
    }
    try {
      const id = await sendFile({api: uploadCalls, file: chosen, sha256: digest, resume, call: send, signal: abort.signal, onProgress: setSent});
      setFollowed(id);
      await queryClient.invalidateQueries({queryKey: opsKeys.upload});
      setStep("checking");
    } catch (failure) {
      if (abort.signal.aborted) return;
      // A fresh-code dialog that was dismissed or a session that ended is handled where it happened; the run is paused either way.
      if (!isHandledError(failure)) setError(failure);
      setStep("paused");
    }
  }

  async function resumeRun() {
    if (!file) return;
    // A hash that failed (a read error) left no digest: the run starts over instead of leaving a Continue that does nothing.
    if (!sha) return begin(file);
    controller.current?.abort();
    const abort = new AbortController();
    controller.current = abort;
    try {
      await upload(file, sha, abort);
    } catch (failure) {
      if (abort.signal.aborted) return;
      setError(failure);
      setStep("paused");
    }
  }

  async function cancelOpen() {
    try {
      // The server's row is read now: the cached one was fetched when the dialog opened and knows nothing of an upload this run created.
      const row = await uploadCalls.current();
      if (row?.state === "open") await send(() => uploadCalls.cancel(row.id));
      await queryClient.invalidateQueries({queryKey: opsKeys.upload});
      reset();
    } catch (failure) {
      if (!isHandledError(failure)) setError(failure);
    }
  }

  const pct = step === "hashing" && file ? hashed / file.size : sent ? sent.sentBytes / Math.max(1, sent.totalBytes) : 0;
  const failReason = t((errorKey(server?.error_code) ?? "lastError.unknown") as never);

  return (
    <div className="flex flex-col gap-4" data-testid="bundle-upload" data-step={step}>
      <p className="text-muted text-sm">{t("upload.help")}</p>

      {/* Asked at every opening: until it answers, or when it fails, the dialog cannot know of an earlier upload, and says so. */}
      {step === "choose" && current.isPending ? (
        <p role="status" className="text-muted text-sm" data-testid="upload-looking">
          {t("upload.looking")}
        </p>
      ) : null}
      {step === "choose" || step === "checking" ? <RefreshFailed error={current.error} onRetry={() => current.refetch()} /> : null}

      {step === "choose" && server?.state === "failed" ? (
        <p className="bg-default rounded-(--radius-box) p-3 text-sm" data-testid="upload-last-failed">
          {t("upload.lastFailed", {when: format.relative(server.created_at), reason: failReason})}
        </p>
      ) : null}

      {step === "choose" && server?.state === "open" ? (
        <div className="bg-default flex flex-col gap-2 rounded-(--radius-box) p-3 text-sm" data-testid="upload-open-row">
          <p>{t("upload.openRow", {size: sizeLabel(server.size_bytes), chunks: server.next_chunk})}</p>
          <p className="text-muted">{t("upload.openRowHint")}</p>
          <Button size="sm" variant="tertiary" className="self-start" isDisabled={pending} onPress={() => void cancelOpen()}>
            {t("upload.cancelOpen")}
          </Button>
        </div>
      ) : null}

      {step === "choose" || step === "hashing" ? (
        <div className="flex flex-col gap-2">
          <input
            ref={input}
            type="file"
            accept=".ctrlz"
            className="sr-only"
            tabIndex={-1}
            aria-hidden="true"
            data-testid="upload-input"
            onChange={(event) => {
              const next = event.target.files?.[0] ?? null;
              setFile(next);
              if (next && uploadFit(next.size) === "ok") void begin(next);
              else setStep("choose");
            }}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="secondary" isDisabled={step === "hashing"} onPress={() => input.current?.click()} data-testid="upload-pick">
              <Icon name="upload" className="size-4" />
              {file ? t("upload.change") : t("upload.pick")}
            </Button>
            {file ? (
              <span className="min-w-0 truncate text-sm">
                <Tech mono={false}>{file.name}</Tech> <span className="text-muted">(<Tech>{sizeLabel(file.size)}</Tech>)</span>
              </span>
            ) : (
              <span className="text-muted text-sm">{t("upload.none")}</span>
            )}
          </div>
          {fit === "empty" ? <p className="text-xs text-(--danger-text)">{t("upload.empty")}</p> : null}
        </div>
      ) : null}

      {fit === "too_large" ? (
        <div className="bg-default flex flex-col gap-2 rounded-(--radius-box) p-3 text-sm" data-testid="upload-too-large">
          <p className="font-medium">{t("upload.tooLarge.title", {max: format.number(UPLOAD_MAX_BYTES / 1_048_576)})}</p>
          <p className="text-muted">{t("upload.tooLarge.text")}</p>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Tech className="text-sm [overflow-wrap:anywhere]">{IMPORT_COMMAND}</Tech>
            <CopyButton text={IMPORT_COMMAND} label={t("upload.tooLarge.copy")} />
          </div>
        </div>
      ) : null}

      {step === "hashing" || step === "sending" ? (
        <ProgressBar aria-label={step === "hashing" ? t("upload.hashing") : t("upload.sending")} value={Math.round(pct * 100)} data-testid="upload-progress">
          <Label>{step === "hashing" ? t("upload.hashing") : t("upload.sending")}</Label>
          <ProgressBar.Output />
          <ProgressBar.Track>
            <ProgressBar.Fill />
          </ProgressBar.Track>
        </ProgressBar>
      ) : null}
      {step === "sending" && sent ? (
        <p className="text-muted text-xs" data-testid="upload-chunks">
          {t("upload.chunkOf", {done: Math.min(sent.chunk + 1, sent.chunks), total: sent.chunks})}
        </p>
      ) : null}

      {step === "paused" ? (
        <div className="flex flex-col gap-3" data-testid="upload-paused">
          {mismatch ? (
            <p role="alert" className="text-sm text-(--danger-text)">
              {t("upload.mismatch")}
            </p>
          ) : (
            <p role="alert" className="text-sm text-(--danger-text)">
              {error ? errorText(error) : t("upload.paused")}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            {!mismatch ? (
              <PrimaryButton isDisabled={pending} onPress={() => void resumeRun()} data-testid="upload-continue">
                {t("upload.continue")}
              </PrimaryButton>
            ) : null}
            <Button variant="tertiary" isDisabled={pending} onPress={() => void cancelOpen()} data-testid="upload-cancel">
              {t("upload.cancelOpen")}
            </Button>
          </div>
        </div>
      ) : null}

      {outcome === "checking" ? (
        <p role="status" className="text-sm" data-testid="upload-checking">
          {t("upload.checking")}
        </p>
      ) : null}
      {outcome === "taken" ? (
        <div className="flex flex-col gap-3" data-testid="upload-taken" role="status">
          <p className="text-sm">{t("upload.taken")}</p>
          <Link href="/updates/bundles" className={buttonVariants({variant: "secondary", size: "sm"})}>
            {t("upload.toBundles")}
          </Link>
          {/* A dialog opened while a file was being checked shows no picker, and an offline release is several files. */}
          <Button variant="tertiary" size="sm" className="self-start" onPress={reset}>
            {t("upload.another")}
          </Button>
        </div>
      ) : null}
      {outcome === "failed" ? (
        <div className="flex flex-col gap-3" data-testid="upload-failed">
          <p role="alert" className="text-sm text-(--danger-text)">
            {t("upload.failed", {reason: failReason})}
          </p>
          <Button variant="secondary" size="sm" className="self-start" onPress={reset}>
            {t("upload.another")}
          </Button>
        </div>
      ) : null}
    </div>
  );
}
