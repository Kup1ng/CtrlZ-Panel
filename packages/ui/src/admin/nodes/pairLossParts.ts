import type {NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import type {PairView} from "@ctrlz/api-client/admin/hooks/pairs.ts";
import type {XrayConfigView} from "@ctrlz/api-client/admin/hooks/xray.ts";

// The parts of the warning of a pair change that need no DOM (p4b-proxy 13.1, finding T404-loc-1). Tested in pairLossParts.test.ts.

export type PairTarget = {primary: string; fallback: string};

type Members = Pick<PairView, "primary_node_id" | "fallback_node_id">;

/** The nodes of the new pair that the global pair does not hold now: only they can lack a location it shares. */
export function joiningNodes(global: Members, target: PairTarget): string[] {
  return [target.primary, target.fallback].filter((id) => id !== global.primary_node_id && id !== global.fallback_node_id);
}

/**
 * The node the exits are copied from: a node of the global pair, which has every location the pair shares. One that stays in the pair
 * is preferred, and a revoked one is never offered (its page offers no copy either).
 */
export function copySources<N extends Pick<NodeView, "id" | "status">>(global: Members, target: PairTarget, nodes: readonly N[]): N | undefined {
  const old = [global.primary_node_id, global.fallback_node_id]
    .map((id) => nodes.find((n) => n.id === id))
    .filter((n): n is N => n !== undefined && n.status !== "revoked");
  return old.find((n) => n.id === target.primary || n.id === target.fallback) ?? old[0];
}

/** The ids of the enabled exits of `theirs` that give a location of `lost` for which `mine` has no enabled exit. */
export function exitsToCopy(
  theirs: readonly Pick<XrayConfigView, "id" | "enabled" | "location">[],
  mine: readonly Pick<XrayConfigView, "enabled" | "location">[],
  lost: readonly string[],
): string[] {
  const has = new Set(mine.filter((c) => c.enabled).map((c) => c.location.id));
  return theirs.filter((c) => c.enabled && lost.includes(c.location.id) && !has.has(c.location.id)).map((c) => c.id);
}
