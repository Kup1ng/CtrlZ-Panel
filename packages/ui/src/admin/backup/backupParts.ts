import type {BackupView} from "@ctrlz/api-client/admin/hooks/hostOps.ts";

// p7-admin-ops 9.11 as functions: how a backup state reads, how full the disk is, and whether the rehearsal is late.

export type Tone = "success" | "warning" | "danger" | "default";

export function backupTone(state: BackupView["state"]): Tone {
  switch (state) {
    case "ok":
      return "success";
    case "never_run":
      return "default";
    case "late":
    case "no_off_site":
    case "no_recipient":
      return "warning";
    case "gap":
    case "failed":
    case "audit_chain_broken":
    case "reading_failed":
      return "danger";
  }
}

/** The used share of the disk as a fraction, or `null` when the host did not report both numbers. */
export function usedFraction(view: Pick<BackupView, "free_bytes" | "total_bytes">): number | null {
  if (view.free_bytes === undefined || view.total_bytes === undefined || view.total_bytes <= 0) return null;
  return Math.min(1, Math.max(0, 1 - view.free_bytes / view.total_bytes));
}

/** A rehearsal is late when its due date has passed; one that was never done and has no due date is not late, it is unknown. */
export function rehearsalLate(view: Pick<BackupView, "rehearsal_due_at">, now: number = Date.now()): boolean {
  return view.rehearsal_due_at !== undefined && Date.parse(view.rehearsal_due_at) < now;
}

/** The newest object of each kind in a fixed order, so the table does not move when the API sends them in another. */
export const OBJECT_KINDS = ["base", "wal", "clickhouse", "secrets"] as const;

export function objectsInOrder<T extends {kind: string}>(objects: readonly T[]): T[] {
  return OBJECT_KINDS.flatMap((kind) => objects.filter((o) => o.kind === kind).slice(0, 1));
}
