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
