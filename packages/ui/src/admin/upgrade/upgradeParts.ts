import type {UpgradeNode, UpgradeView} from "@ctrlz/api-client/admin/hooks/hostOps.ts";

import type {Tone} from "../backup/backupParts.ts";

// p7-admin-ops 10.7 as functions.

export function upgradeTone(state: UpgradeView["state"]): Tone {
  switch (state) {
    case "up_to_date":
      return "success";
    case "staged":
    case "running":
      return "warning";
    case "stopped_at_node":
    case "failed_rolled_back":
    case "rollback_closed":
      return "danger";
  }
}

export function nodeTone(state: UpgradeNode["state"]): Tone {
  switch (state) {
    case "ok":
      return "success";
    case "requested":
      return "warning";
    case "idle":
      return "default";
    case "rolled_back":
    case "failed":
    case "refused":
      return "danger";
  }
}

/** A node that runs another version than the release in use: the table marks it. */
export function behind(node: Pick<UpgradeNode, "version">, release: string): boolean {
  return node.version !== release;
}

/** The share of a run's steps that finished, for the line above the steps; a failed step is not finished. */
export function stepsDone(steps: readonly {state: "pending" | "running" | "ok" | "failed"}[]): {done: number; total: number} {
  return {done: steps.filter((s) => s.state === "ok").length, total: steps.length};
}
