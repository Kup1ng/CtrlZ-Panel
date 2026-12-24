import type {AdminIpClaim, LimitUsage, TenantView} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {toAsciiDigits} from "@ctrlz/i18n/digits.ts";

// p7-admin-ops 5.1 to 5.5 and 7.3, as functions: which actions a user's page offers for the state it reads, how a limit sits against its use, and the
// steps of an erasure. The API decides every one of them; these only keep the page from offering what it already knows will be refused, and say why.

export type TenantAction = "suspend" | "activate" | "reset" | "resetSignIn" | "logout" | "delete" | "undelete" | "plan" | "caps" | "reissue" | "changePhone" | "cancelPhone";

type ActionView = Pick<TenantView, "status" | "security" | "erasure" | "phone_change">;

/**
 * What the page offers. A `deleting` account is read only (5.1): the one thing left is the undo, of an admin's deletion or the user's own, while the server
 * still sends `undo_until` (inside the seven days and before the erasure began, 5.11). A suspended account may be activated and every other act still applies, because a
 * suspension is the moment an admin looks at the account. Re-issue is for a user who still holds an admin-issued password (5.6, AUTH 10.7).
 * A change of number (5.12) is asked for an active account whose user chose their own password, one at a time, and while it waits the
 * sign-in is not reset and no password is issued again: either would hand the account to whoever asked for the change and take from the
 * person the session they cancel with. `reset` stays the key of the other writes on a live account (unlock, range, hold).
 */
export function tenantActions(view: ActionView, now: number = Date.now()): Record<TenantAction, boolean> {
  const live = view.status !== "deleting";
  const undo = view.erasure?.undo_until !== undefined && Date.parse(view.erasure.undo_until) > now;
  const waiting = view.phone_change !== undefined;
  return {
    suspend: view.status === "active",
    activate: view.status === "suspended",
    reset: live,
    resetSignIn: live && !waiting,
    logout: live,
    delete: live,
    undelete: view.status === "deleting" && undo,
    plan: live,
    caps: live,
    reissue: live && !waiting && view.security.one_time_password_expires_at !== undefined && !view.security.totp_enabled,
    changePhone: view.status === "active" && !waiting && view.security.one_time_password_expires_at === undefined,
    cancelPhone: live && waiting,
  };
}

/**
 * Whether taking this deletion back holds the number and the way of signing in until the user has signed in once (p7-admin-ops 5.11, the
 * `sign_in_needed` test of migration 0212). Only an account that an administrator deleted before anyone had signed in to it is not held,
 * so the dialog must not warn of a dead end there.
 */
export function undeleteHolds(view: Pick<TenantView, "erasure" | "last_login_at">): boolean {
  return view.last_login_at !== undefined || view.erasure?.requested_by === "user";
}

/**
 * Whether the hold above cannot be ended before the account is activated: it comes back suspended, and a suspended account takes no sign-in.
 * Until then the resets and the one-time password that a suspension allows before a deletion are refused (review ACCOUNT-C5-4).
 */
export function undeleteNeedsActivation(view: Pick<TenantView, "erasure" | "last_login_at">): boolean {
  return view.erasure?.returns_suspended === true && undeleteHolds(view);
}

/** A canonical IPv4 prefix from /24 to /32: dotted decimals with no leading zero, and no host bits (p7-admin-ops 6.5). The server stays the judge. */
export type RangeParse = {ok: true; address: number; bits: number} | {ok: false};

/**
 * Reads the cidr the admin typed for an added range. Only what the server also accepts passes: four decimal octets without leading zeros, a width of 24 to
 * 32 and no bit set after the width. A text the server would answer `invalid` or `out_of_range` keeps Confirm off, so the admin does not meet that as a failure.
 */
export function parseRange(text: string): RangeParse {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(text.trim());
  if (!m) return {ok: false};
  const octets = m.slice(1, 5);
  if (octets.some((o) => (o.length > 1 && o.startsWith("0")) || Number(o) > 255)) return {ok: false};
  const bitsText = m[5]!;
  const bits = Number(bitsText);
  if ((bitsText.length > 1 && bitsText.startsWith("0")) || bits < 24 || bits > 32) return {ok: false};
  // >>> 0 keeps the word unsigned: a first octet of 128 or more must not turn the whole address negative.
  const address = octets.reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
  const host = bits === 32 ? 0 : (2 ** (32 - bits)) - 1;
  if ((address & host) !== 0) return {ok: false};
  return {ok: true, address, bits};
}

const PRESS_WINDOW_MS = 24 * 60 * 60 * 1000;

/**
 * The claims that would prove a range: this Endpoint's `active` claims from a press of its link (`source = link`, a /32) that lie inside the range and were proven
 * less than 24 hours ago (6.5). The page sees only this account's claims, so it is a hint: the function decides, and an answer `ip_not_proven` is what the admin meets
 * when the hint was wrong. A range claim, another Endpoint's claim and an old press are not counted.
 *
 * `now` is the server's time as near as the page knows it, because `proven_at` is the server's. There is no lower bound on the age: a press that reads as later
 * than `now` is one made after the clock was read (or while the offset is off by a little), never one that did not happen.
 */
export function recentPresses(view: Pick<TenantView, "claims">, endpointId: string, cidr: string, now: number = Date.now()): AdminIpClaim[] {
  const range = parseRange(cidr);
  if (!range.ok) return [];
  const mask = (0xffffffff << (32 - range.bits)) >>> 0; // range.bits is 24 to 32 here
  return view.claims.filter((c) => {
    if (c.endpoint_id !== endpointId || c.state !== "active" || c.source !== "link" || !c.proven_at) return false;
    const inside = parseRange(c.cidr);
    if (!inside.ok || inside.bits !== 32) return false;
    if (((inside.address & mask) >>> 0) !== (range.address >>> 0)) return false;
    return now - Date.parse(c.proven_at) < PRESS_WINDOW_MS;
  });
}

export {limitLevel, meterFraction, type LimitLevel} from "../../data/limitMeter.ts";

/** A limit the dialogs mark: lower than what the user already uses. Nothing is deleted by it (7.3), so it is a note and not a block. */
export function belowUsage(limit: number | null | undefined, usage: LimitUsage | undefined): boolean {
  return limit !== null && limit !== undefined && usage?.used !== undefined && limit < usage.used;
}

export type ErasureStepId = "nodes" | "purge" | "analytics" | "done";
export type ErasureStep = {id: ErasureStepId; at?: string};

/** The steps of an erasure in the order they run (5.5), each with its time when it has one. */
export function erasureSteps(row: {nodes_cleared_at?: string | undefined; purged_at?: string | undefined; analytics_masked_at?: string | undefined; done_at?: string | undefined}): ErasureStep[] {
  return [
    {id: "nodes", ...(row.nodes_cleared_at ? {at: row.nodes_cleared_at} : {})},
    {id: "purge", ...(row.purged_at ? {at: row.purged_at} : {})},
    {id: "analytics", ...(row.analytics_masked_at ? {at: row.analytics_masked_at} : {})},
    {id: "done", ...(row.done_at ? {at: row.done_at} : {})},
  ];
}

/** `open`: not done and not taken back. */
export function erasureOpen(row: {done_at?: string | undefined; undone_at?: string | undefined}): boolean {
  return !row.done_at && !row.undone_at;
}

/**
 * Whether the user page still exists for this erasure: the tenant row is gone from the purge step on (once the seven days of grace are over), and an undone erasure has an
 * active account again. `open` is not the same question: an erasure past its purge is open and has no page to open.
 */
export function erasureHasUser(row: {purged_at?: string | undefined; done_at?: string | undefined; undone_at?: string | undefined}): boolean {
  if (row.undone_at) return true;
  return !row.purged_at && !row.done_at;
}

/** The event names of `tenant_admin_events` that read as a sentence key (`events.<action>`); any other is shown as the tech name. */
export const KNOWN_EVENTS = [
  "tenant.suspend",
  "tenant.activate",
  "tenant.delete",
  "tenant.undelete",
  "tenant.plan_change",
  "tenant.caps_change",
  "user.reset",
  "user.logout",
  "user.password_reissue",
  "user.phone_change_request",
  "user.phone_change_cancel",
  "profile.unlock_admin",
  "endpoint.hold",
  "claim.lift",
  "claim.admin_add",
  "claim.admin_delete",
  "claim.suspend",
] as const;

export const isKnownEvent = (action: string): action is (typeof KNOWN_EVENTS)[number] => (KNOWN_EVENTS as readonly string[]).includes(action);

/**
 * The phone as the confirm of a deletion compares it: digits only, so `+98 912 000 1001` and `09120001001` are one number to the eye. It is the typed number
 * that the API checks (after its own normaliser); this only enables the button when the page can see it matches, so the admin retypes before the call, not after.
 */
export function phoneMatches(typed: string, phone: string): boolean {
  // Persian and Arabic-Indic digits and full-width forms are digits to the server normaliser, so they are here too; without it a Persian keyboard
  // reduces to the empty string and the confirm never enables. The country code is cut by length (a national number is 10 digits), so a number that
  // happens to start with 98 is not mistaken for one with a prefix.
  const norm = (value: string) => {
    let d = toAsciiDigits(value.normalize("NFKC")).replace(/[^0-9]/g, "");
    if (d.startsWith("0098") && d.length > 10) d = d.slice(4);
    else if (d.startsWith("98") && d.length > 10) d = d.slice(2);
    return d.startsWith("0") ? d.slice(1) : d;
  };
  return norm(typed) !== "" && norm(typed) === norm(phone);
}

/**
 * With no SMS gateway, a reset the server answers `use_forgot_password` leaves the admin nowhere, because that page can send nobody a
 * code (p1-auth 12.5; the exception that would let an admin reset such an account is question 49 of section 19 and is not decided).
 * This names the two resets that end so, for the dialog to say why instead of offering a press that fails.
 */
export function resetWithoutSms(kind: "password" | "totp" | "passkeys", security: TenantView["security"], now: number): "noSecondFactor" | "passwordInstead" | null {
  const oneTime = security.one_time_password_expires_at;
  // An admin's one-time password is answered `use_reissue`, which works without SMS, unless passkeys are enforced.
  if (kind === "password" && !security.totp_enabled && (oneTime === undefined || security.enforce_passkey)) return "noSecondFactor";
  // The one-time password of a password reset ran out unused: the authenticator is not reset then, the password is.
  if (kind === "totp" && security.totp_enabled && oneTime !== undefined && Date.parse(oneTime) <= now) return "passwordInstead";
  return null;
}
