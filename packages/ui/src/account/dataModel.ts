import type {Retention} from "@ctrlz/api-client/hooks/retention.ts";

// P5 7.1, 7.4 and 8.8: the small rules of the statistics and deletion rows, apart from the components so a test can state them.

export const RAW_DAYS = [1, 3, 7, 30] as const;
export const AGG_MONTHS = [1, 3, 6, 12] as const;

export type RawDays = (typeof RAW_DAYS)[number];
export type AggMonths = (typeof AGG_MONTHS)[number];

export function parseRawDays(id: string): RawDays | null {
  const n = Number(id);
  return (RAW_DAYS as readonly number[]).includes(n) ? (n as RawDays) : null;
}

export function parseAggMonths(id: string): AggMonths | null {
  const n = Number(id);
  return (AGG_MONTHS as readonly number[]).includes(n) ? (n as AggMonths) : null;
}

/** A value that goes down hides data that is there now, which is what the server asks `confirm` for (7.1). A rise needs none. */
export function retentionDecreases(stored: Retention, next: Retention): boolean {
  return next.raw_days < stored.raw_days || next.aggregate_months < stored.aggregate_months;
}

export function retentionChanged(stored: Retention, next: Retention): boolean {
  return next.raw_days !== stored.raw_days || next.aggregate_months !== stored.aggregate_months;
}

/** What Delete Account asks for beyond the reauth: the number always, the password and the code when the account has them (7.4). */
export function deleteNeeds(me: {user: {has_password: boolean}; security: {totp_enabled: boolean}}) {
  return {password: me.user.has_password, totp: me.security.totp_enabled};
}
