import type {QueryClient} from "@tanstack/react-query";

import {required} from "../core.ts";
import {ApiError} from "../errors.ts";
import {adminApi} from "./client.ts";
import {rememberStepUp, type StepUpTarget} from "../stepUp.ts";
import {adminMeKeys, type AdminMe} from "./session.ts";

// Spec 11.3. The fresh-TOTP window of an admin: two hours after a code (D88), during which the routes marked
// `admin-fresh` in the document work (AUTH 10.5). Everything the window needs that is not a dialog is here, so
// it can be tested without a DOM. The dialog is `packages/ui/src/auth/FreshTotpDialog.tsx`, which hands a
// `totp_fresh_required` error to the recovery of `feedback/handleApiError.ts` and repeats the failed call once.

/** The longest the window can last, as AUTH 10.5 has it. Only used to bound a clock that is wrong. */
export const FRESH_WINDOW_MS = 2 * 60 * 60_000;

/**
 * `POST /auth/totp/fresh`. The answer carries `fresh_until`, which is written into the cached `/me` so the indicator
 * in the shell moves at once, without a second request. The code is never kept: not in the cache, not in a key.
 */
export async function submitFreshTotp(queryClient: QueryClient, code: string): Promise<string> {
  const made = required(await adminApi.POST("/auth/totp/fresh", {body: {code}}));
  // Without `for` the answer is the window (200); a 201 here would be a token this call did not ask for.
  if (!("fresh_until" in made)) throw new ApiError(502, "unknown");
  const {fresh_until} = made;
  queryClient.setQueryData<AdminMe>(adminMeKeys.all, (me) => (me ? {...me, fresh_until} : me));
  return fresh_until;
}

/**
 * `POST /auth/totp/fresh {code, for}` (AUTH 3.5a): a token for one request, answered 201. The window is not opened and the cached `/me` does
 * not move. The token waits in memory for the one repeat of the failed call and nowhere else.
 */
export async function submitStepUpTotp(code: string, target: StepUpTarget): Promise<void> {
  const made = required(await adminApi.POST("/auth/totp/fresh", {body: {code, for: target}}));
  if (!("token" in made)) throw new ApiError(502, "unknown");
  rememberStepUp(target, made.token);
}

/** When the window ends, or undefined when it is closed or has run out. A bad date reads as closed. */
export function freshUntil(me: Pick<AdminMe, "fresh_until"> | undefined, now: number = Date.now()): Date | undefined {
  if (!me?.fresh_until) return undefined;
  const end = new Date(me.fresh_until);
  const left = end.getTime() - now;
  // A clock that is far off would show a window that is not there: nothing longer than the window itself counts.
  return Number.isNaN(left) || left <= 0 || left > FRESH_WINDOW_MS + 60_000 ? undefined : end;
}
