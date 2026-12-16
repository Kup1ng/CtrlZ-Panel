import type {AdminIpClaim} from "@ctrlz/api-client/admin/hooks/claims.ts";

// p7-admin-ops 6.2 and 6.3 as functions: which act a claim row offers. The API is the judge (an approval of a wider claim is 422, an unapprove of a proven one is
// 409 `claim_state`); these only keep the page from offering what it already knows is refused.

type Row = Pick<AdminIpClaim, "cidr" | "state" | "proven_at" | "approved_by_admin">;

/** The prefix length of an IPv4 range, or `null` for anything else (IPv6 has no approval, D31). */
export function ipv4Prefix(cidr: string): number | null {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(cidr);
  if (!match) return null;
  return match[2] === undefined ? 32 : Number(match[2]);
}

/** `proven` is a claim the tenant took with evidence: an `active` one with a proof time. */
const proven = (row: Row) => row.proven_at !== undefined && row.state === "active";

export function canApprove(row: Row): boolean {
  const prefix = ipv4Prefix(row.cidr);
  return prefix !== null && prefix >= 24 && !row.approved_by_admin && !proven(row) && (row.state === "pending_proof" || row.state === "grace" || row.state === "active");
}

/** Clearing an approval of a proven claim is 409; ending a working claim is a suspension. */
export function canUnapprove(row: Row): boolean {
  return row.approved_by_admin && !proven(row);
}

export function canSuspend(row: Row): boolean {
  return row.state === "active" || row.state === "grace" || row.state === "pending_proof";
}

export function canLift(row: Row): boolean {
  return row.state === "suspended";
}

export type SuspendOutcome = "suspended" | "not_found" | "claim_state";

/** The counts of a batch answer, so the page says "3 suspended, 1 was already not active" and not a bare success. */
export function outcomeCounts(results: readonly {outcome: SuspendOutcome}[]): Record<SuspendOutcome, number> {
  const counts: Record<SuspendOutcome, number> = {suspended: 0, not_found: 0, claim_state: 0};
  for (const r of results) counts[r.outcome] += 1;
  return counts;
}

/** The selection after a toggle, held at the batch bound: a claim past it is not added and the caller says so. */
export function toggleSelected(selected: ReadonlySet<string>, id: string, max: number): ReadonlySet<string> {
  const next = new Set(selected);
  if (next.has(id)) next.delete(id);
  else if (next.size < max) next.add(id);
  return next;
}
