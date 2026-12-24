import {describe, expect, it} from "vitest";

import {canDeleteRange, canLift, canSuspend, outcomeCounts, toggleSelected} from "./claimParts.ts";

const row = (over: Partial<Parameters<typeof canSuspend>[0]> = {}) => ({state: "active" as const, ...over});

describe("which act a claim row offers", () => {
  it("suspends a live claim and lifts a suspended one", () => {
    expect([canSuspend(row({state: "active"})), canLift(row({state: "active"}))]).toEqual([true, false]);
    // The two states the contract still names cannot be held since D82, and the API would refuse them, so the page does not offer them.
    for (const state of ["grace", "pending_proof"] as const) expect([canSuspend(row({state})), canLift(row({state}))]).toEqual([false, false]);
    expect([canSuspend(row({state: "suspended"})), canLift(row({state: "suspended"}))]).toEqual([false, true]);
    expect(canSuspend(row({state: "released"}))).toBe(false);
  });

  // Mutation: the source check dropped (a pressed claim offered for deletion) or the state check dropped (a released range offered again).
  it("deletes only an active range that support made", () => {
    expect(canDeleteRange({state: "active", source: "admin"})).toBe(true);
    expect(canDeleteRange({state: "active", source: "link"})).toBe(false);
    for (const state of ["suspended", "released"] as const) expect(canDeleteRange({state, source: "admin"})).toBe(false);
  });
});

describe("a batch", () => {
  it("counts each outcome", () => {
    expect(outcomeCounts([{outcome: "suspended"}, {outcome: "suspended"}, {outcome: "claim_state"}, {outcome: "not_found"}])).toEqual({suspended: 2, not_found: 1, claim_state: 1});
  });

  it("holds the selection at its bound and toggles off", () => {
    let s: ReadonlySet<string> = new Set();
    s = toggleSelected(s, "a", 2);
    s = toggleSelected(s, "b", 2);
    s = toggleSelected(s, "c", 2);
    expect([...s]).toEqual(["a", "b"]);
    s = toggleSelected(s, "a", 2);
    expect([...s]).toEqual(["b"]);
  });
});
