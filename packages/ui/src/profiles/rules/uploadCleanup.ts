import {isApiError} from "@ctrlz/api-client/errors.ts";

// Upload Folder from the top of the Rules tab makes its folder before the file is sent. When nothing came of the upload that empty folder is
// taken away again, but only when it is certain that the server wrote nothing: a refusal (a 4xx answer, `job_running` included) says so. A
// network error, a timeout or a 5xx may have come after the rules were committed, and deleting the folder then would delete them too.

/** True when `error` is the server's own refusal of the request, so the folder it was meant for is still empty. */
export function uploadWasRefused(error: unknown): boolean {
  return isApiError(error) && error.status >= 400 && error.status < 500;
}

/** What to do with the folder made for an upload, when the dialog goes away. */
export function folderToRemove(state: {made: string | null; filled: boolean; ambiguous: boolean}): string | null {
  return state.made !== null && !state.filled && !state.ambiguous ? state.made : null;
}

/** What the dialog knows about the folder it made. */
export type UploadProgress = {made: string | null; filled: boolean; ambiguous: boolean};

/**
 * The file is about to be sent. Until the server answers, the rules may already be in the folder, so the attempt counts as ambiguous at once: the
 * clean-up that runs when the dialog is unmounted (browser Back, a link) must not delete a folder that an upload in flight is filling (PF-r2-1).
 * Returns what to hand to `uploadFailed` when the request ends in an error.
 */
export function uploadSent(progress: UploadProgress): boolean {
  const before = progress.ambiguous;
  progress.ambiguous = true;
  return before;
}

/** The server answered with the rules written. */
export function uploadFilled(progress: UploadProgress): void {
  progress.filled = true;
}

/**
 * The request ended in an error. A refusal says nothing was written, so the doubt goes back to what it was before this attempt; anything else
 * keeps it, and it stays sticky across later attempts.
 */
export function uploadFailed(progress: UploadProgress, before: boolean, error: unknown): void {
  if (uploadWasRefused(error)) progress.ambiguous = before;
}

/**
 * A job that failed wrote nothing, but it ran long after the dialog was gone, and the person may have put rules of their own into the folder
 * meanwhile. Deleting a folder deletes its rules, so it goes only while the list says it holds none.
 */
export function madeFolderIsEmpty(folders: readonly {id: string; rule_count: number}[], folderId: string): boolean {
  return folders.some((f) => f.id === folderId && f.rule_count === 0);
}
