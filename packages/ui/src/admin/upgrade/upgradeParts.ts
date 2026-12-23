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

/**
 * A node whose bundle is below the target the panel asked of it. The version of a node is a bundle number and the release in use is a panel name, two different counts,
 * so the page compares the node with its own target. A node with no target, or a number that does not read, is not behind.
 */
export function behind(node: Pick<UpgradeNode, "version" | "target">): boolean {
  if (!node.target) return false;
  const have = node.version === "" ? 0 : Number(node.version);
  const want = Number(node.target);
  return Number.isFinite(have) && Number.isFinite(want) && have < want;
}

/** The share of a run's steps that finished, for the line above the steps; a failed step is not finished. */
export function stepsDone(steps: readonly {state: "pending" | "running" | "ok" | "failed"}[]): {done: number; total: number} {
  return {done: steps.filter((s) => s.state === "ok").length, total: steps.length};
}
