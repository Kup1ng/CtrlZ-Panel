import type {AdminIpClaim} from "@ctrlz/api-client/admin/hooks/claims.ts";

// p7-admin-ops 6.3 as functions: which act a claim row offers. The API is the judge (a lift of a claim that is not suspended is 409 `claim_state`); these only keep the
// page from offering what it already knows is refused.

type Row = Pick<AdminIpClaim, "state">;

// Only an `active` claim: since migration 0107 (D82) a claim is `active`, `suspended` or `released`, and the API refuses any other state with `claim_state`. The
// contract still lists `pending_proof` and `grace`, which no row can hold now.
export function canSuspend(row: Row): boolean {
  return row.state === "active";
}

export function canLift(row: Row): boolean {
  return row.state === "suspended";
}

/** Support may take back only a range it made, while it is active (6.4); a pressed claim is the user's own to delete. */
export function canDeleteRange(row: Row & Pick<AdminIpClaim, "source">): boolean {
  return row.state === "active" && row.source === "admin";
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
