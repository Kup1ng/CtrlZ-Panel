import {describe, expect, it} from "vitest";

import {copySources, exitsToCopy, joiningNodes} from "./pairLossParts.ts";

// The warning of a pair change (p4b-proxy 13.1, T404-loc-1): which node is joining, where its exits are copied from, and which.

const global = {primary_node_id: "a", fallback_node_id: "b"};
const node = (id: string, status: "active" | "revoked" = "active") => ({id, status});
const exit = (id: string, location: string, enabled = true) => ({id, enabled, location: {id: location, wire_id: 1}});

describe("the exits a pair change offers to copy", () => {
  // Mutation: joiningNodes returns both members of the target, and the page offers to copy a node's exits to itself.
  it("names only the nodes the global pair does not hold", () => {
    expect(joiningNodes(global, {primary: "a", fallback: "c"})).toEqual(["c"]);
    expect(joiningNodes(global, {primary: "c", fallback: "d"})).toEqual(["c", "d"]);
    expect(joiningNodes(global, {primary: "b", fallback: "a"})).toEqual([]);
  });

  // Mutation: copySources takes the first member of the global pair and offers the node that leaves, or a revoked one.
  it("copies from a member that stays, and never from a revoked one", () => {
    const nodes = [node("a"), node("b"), node("c")];
    expect(copySources(global, {primary: "c", fallback: "b"}, nodes)?.id).toBe("b");
    expect(copySources(global, {primary: "c", fallback: "d"}, nodes)?.id).toBe("a");
    expect(copySources(global, {primary: "a", fallback: "c"}, [node("a", "revoked"), node("b")])?.id).toBe("b");
    expect(copySources(global, {primary: "a", fallback: "c"}, [node("a", "revoked"), node("b", "revoked")])).toBeUndefined();
  });

  // Mutation: exitsToCopy drops the check of what the joining node has, and offers a second exit of a location it has already; or
  // drops the check of the switch, and offers an exit that shares nothing.
  it("takes the enabled exits of the lost locations the joining node has none of", () => {
    const theirs = [exit("1", "de"), exit("2", "fr"), exit("3", "nl"), exit("4", "de", false), exit("5", "us")];
    const mine = [exit("9", "fr"), exit("8", "nl", false)];
    expect(exitsToCopy(theirs, mine, ["de", "fr", "nl"])).toEqual(["1", "3"]);
  });
});
