import type {Middleware} from "openapi-fetch";

import type {components} from "./generated/panel";

/** The body of `POST /auth/reauth`, which carries the `for` of a step-up. */
export type ReauthRequest = components["schemas"]["ReauthRequest"];

// AUTH 3.5a (D88, second half). A route of the owner's every-time list answers 403 `step_up_required` until the request carries a token
// made for exactly that request. A dialog makes the token (`POST /auth/reauth {for}` or `/auth/totp/fresh {code, for}`, answered 201) and
// the failed call is repeated once. The hooks that make the calls know nothing of it, so the token waits here, in memory, and the next
// request to the same method and path takes it into the `X-Ctrlz-Step-Up` header. One slot, one use: the slot is emptied by the request
// that takes it, whatever the answer, so a token is never sent twice and nothing keeps it. It is a credential: never in storage, in a URL
// or in a log.

export const STEP_UP_HEADER = "X-Ctrlz-Step-Up";

/** The target a token is made for: the method and the path below the API's base URL, without the query. */
export type StepUpTarget = {method: "POST" | "PUT" | "PATCH" | "DELETE"; path: string};

/** `METHOD /path`, the text the server binds a token to and `for` is parsed back from. */
export function stepUpText(target: StepUpTarget): string {
  return `${target.method} ${target.path}`;
}

export function parseStepUpText(text: string): StepUpTarget | undefined {
  const i = text.indexOf(" ");
  if (i < 0) return undefined;
  const method = text.slice(0, i);
  const path = text.slice(i + 1);
  if (method !== "POST" && method !== "PUT" && method !== "PATCH" && method !== "DELETE") return undefined;
  return path.startsWith("/") ? {method, path} : undefined;
}

let slot: {target: string; token: string} | null = null;

/** Keeps a token for the next request to `target`, replacing any other. */
export function rememberStepUp(target: StepUpTarget, token: string): void {
  slot = {target: stepUpText(target), token};
}

/**
 * Takes the waiting token for `target` out of the slot and hands it to the caller, or returns undefined when none waits for it. A page that
 * must send the same token again after a refusal that keeps it (a weak new password) takes it here and sends it itself in the header.
 */
export function takeStepUp(target: StepUpTarget): string | undefined {
  if (!slot || slot.target !== stepUpText(target)) return undefined;
  const {token} = slot;
  slot = null;
  return token;
}

/** Forgets the token, if any. */
export function forgetStepUp(): void {
  slot = null;
}

/** For tests: whether a token waits. */
export function hasStepUp(): boolean {
  return slot !== null;
}

/** The path part of a base URL: a path on this origin as it is, an absolute URL (a test's) cut to its path. */
function basePath(baseUrl: string): string {
  if (baseUrl.startsWith("/")) return baseUrl;
  try {
    return new URL(baseUrl).pathname;
  } catch {
    return baseUrl;
  }
}

/** The target of a request: `METHOD /path` below the base URL. A request outside the base URL has none. */
export function stepUpTargetOf(request: Request, baseUrl: string): string | undefined {
  const {pathname} = new URL(request.url);
  const prefix = basePath(baseUrl).replace(/\/+$/, "");
  if (!pathname.startsWith(prefix + "/")) return undefined;
  return `${request.method.toUpperCase()} ${pathname.slice(prefix.length)}`;
}

/** Puts the waiting token on the request it was made for, and empties the slot. */
export const stepUpMiddleware: Middleware = {
  onRequest({request, options}) {
    if (!slot) return undefined;
    const target = stepUpTargetOf(request, options.baseUrl);
    if (target !== slot.target) return undefined;
    request.headers.set(STEP_UP_HEADER, slot.token);
    slot = null;
    return request;
  },
};
