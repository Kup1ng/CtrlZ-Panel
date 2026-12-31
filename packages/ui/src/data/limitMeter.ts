// The meter of a limit against its use, shared by the admin's user page and the tenant's "Plan and usage" (p7-admin-ops 5.1 and 7.4).

export type LimitLevel = "none" | "ok" | "warn" | "over";

/** From 80 percent the meter warns, and past the limit it says so (7.4); a limit with no count has no level. */
export function limitLevel(limit: number, used: number | undefined): LimitLevel {
  if (used === undefined) return "none";
  if (used > limit) return "over";
  if (limit > 0 && used / limit >= 0.8) return "warn";
  return "ok";
}

/** The width of a meter as a fraction between 0 and 1. A limit of zero with use is full. */
export function meterFraction(limit: number, used: number | undefined): number {
  if (used === undefined || used <= 0) return 0;
  if (limit <= 0) return 1;
  return Math.min(1, used / limit);
}
