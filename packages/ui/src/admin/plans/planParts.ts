import {PLAN_LIMIT_MAX} from "@ctrlz/api-client/admin/hooks/plans.ts";
import {PLAN_LIMIT_KEYS, type PlanLimitKey} from "@ctrlz/api-client/admin/hooks/tenants.ts";

// p7-admin-ops 7.1 and 7.3 as functions: the editor of a plan holds every limit as a number or empty, and says what a limit lowered or closed does before it is saved.

export type PlanDraft = {name: string; description: string; limits: Record<PlanLimitKey, number | undefined>};

export const PLAN_NAME_MAX = 64;
export const PLAN_DESCRIPTION_MAX = 200;

export function emptyDraft(): PlanDraft {
  return {name: "", description: "", limits: Object.fromEntries(PLAN_LIMIT_KEYS.map((k) => [k, undefined])) as PlanDraft["limits"]};
}

/** A draft from a plan that exists (or a copy of one, for "Duplicate"). */
export function draftOf(plan: {name: string; description: string} & Record<PlanLimitKey, number>): PlanDraft {
  return {name: plan.name, description: plan.description, limits: Object.fromEntries(PLAN_LIMIT_KEYS.map((k) => [k, plan[k]])) as PlanDraft["limits"]};
}

/**
 * What one daily row of the log ceiling holds on the panel's disk: 45 bytes a row for each day of raw log and 3 bytes for 90 days of
 * rollups (p5-analytics 5.6), at 7 days of raw log and at the 30 an account can choose. The admin is shown both, since the account
 * picks its own and the longer one holds nearly three times as much. It is the figure of ordinary names: an account of long random ones
 * holds up to about three times as much, which the message says.
 */
export const LOG_ROW_DISK_BYTES = {7: 585, 30: 1620} as const;

/** The disk, in GB with one decimal, that an account holds for each node when it fills a ceiling of `rows` a day with `days` of raw log. */
export const logDiskGB = (rows: number, days: keyof typeof LOG_ROW_DISK_BYTES): number => Math.round((rows * LOG_ROW_DISK_BYTES[days]) / 1e8) / 10;

export type DraftProblem = "name" | "limit";

/** What stops a save: an empty name, or a limit that is empty or outside 0 and its maximum. The fields say which; this only decides the button. */
export function draftProblem(draft: PlanDraft): DraftProblem | null {
  if (draft.name.trim() === "" || [...draft.name.trim()].length > PLAN_NAME_MAX) return "name";
  for (const key of PLAN_LIMIT_KEYS) {
    const value = draft.limits[key];
    if (value === undefined || !Number.isInteger(value) || value < 0 || value > PLAN_LIMIT_MAX[key]) return "limit";
  }
  return null;
}

/** The body of the write: whole numbers only, which `draftProblem` has already seen. */
export function planBody(draft: PlanDraft) {
  return {name: draft.name.trim(), description: draft.description.trim(), ...(draft.limits as Record<PlanLimitKey, number>)};
}

/** The limits a draft lowers against the plan it edits (a new plan lowers nothing). A lower limit deletes nothing; it refuses the next add (7.3). */
export function loweredLimits(before: Record<PlanLimitKey, number> | null, draft: PlanDraft): PlanLimitKey[] {
  if (!before) return [];
  return PLAN_LIMIT_KEYS.filter((k) => {
    const next = draft.limits[k];
    return next !== undefined && next < before[k];
  });
}

/** The limits a draft sets to zero, which closes the feature (D56). */
export function closedLimits(draft: PlanDraft): PlanLimitKey[] {
  return PLAN_LIMIT_KEYS.filter((k) => draft.limits[k] === 0);
}

/** A plan cannot be deleted while it is the default or holds tenants; the page says why and leaves the API to be the judge. */
export function deleteBlock(plan: {is_default: boolean; tenants: number}): "default" | "in_use" | null {
  if (plan.is_default) return "default";
  if (plan.tenants > 0) return "in_use";
  return null;
}
