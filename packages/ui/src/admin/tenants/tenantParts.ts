import type {LimitUsage, TenantView} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {toAsciiDigits} from "@ctrlz/i18n/digits.ts";

// p7-admin-ops 5.1 to 5.5 and 7.3, as functions: which actions a user's page offers for the state it reads, how a limit sits against its use, and the
// steps of an erasure. The API decides every one of them; these only keep the page from offering what it already knows will be refused, and say why.

export type TenantAction = "suspend" | "activate" | "reset" | "logout" | "delete" | "undelete" | "plan" | "caps" | "reissue";

type ActionView = Pick<TenantView, "status" | "security" | "erasure">;

/**
 * What the page offers. A `deleting` account is read only (5.1): the one thing left is the undo, and only for an admin's own deletion that is under 24 hours
 * old (`undo_until` is present while it can still be taken back, 5.5). A suspended account may be activated and every other act still applies, because a
 * suspension is the moment an admin looks at the account. Re-issue is for a user who still holds an admin-issued password (5.6, AUTH 10.7).
 */
export function tenantActions(view: ActionView, now: number = Date.now()): Record<TenantAction, boolean> {
  const live = view.status !== "deleting";
  const undo = view.erasure?.requested_by === "admin" && view.erasure.undo_until !== undefined && Date.parse(view.erasure.undo_until) > now;
  return {
    suspend: view.status === "active",
    activate: view.status === "suspended",
    reset: live,
    logout: live,
    delete: live,
    undelete: view.status === "deleting" && undo,
    plan: live,
    caps: live,
    reissue: live && view.security.one_time_password_expires_at !== undefined && !view.security.totp_enabled,
  };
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
 * Whether the user page still exists for this erasure: the tenant row is gone from the purge step on (24 hours after the request), and an undone erasure has an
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
  "profile.unlock_admin",
  "endpoint.hold",
  "claim.approve",
  "claim.unapprove",
  "claim.lift",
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
