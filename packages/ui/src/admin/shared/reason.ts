import type {AdminReason} from "@ctrlz/api-client/admin/hooks/tenants.ts";

// The `{reason, note?}` of p7-admin-ops 4. Pure, so a test can hold the rule without a DOM.

export const NOTE_MAX = 300;

export type ReasonValue = {reason: AdminReason; note?: string};

/** The `{reason, note?}` of the contract from what a dialog holds. A note of spaces is no note, and the API refuses an empty one (`minLength: 1`). */
export function reasonBody(reason: AdminReason, note: string): ReasonValue {
  const text = note.trim();
  return text === "" ? {reason} : {reason, note: text};
}
