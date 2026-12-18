import {describe, expect, it} from "vitest";

import {canLift, canSuspend, outcomeCounts, toggleSelected} from "./claimParts.ts";

const row = (over: Partial<Parameters<typeof canSuspend>[0]> = {}) => ({state: "active" as const, ...over});

describe("which act a claim row offers", () => {
  it("suspends a live claim and lifts a suspended one", () => {
    for (const state of ["active", "grace", "pending_proof"] as const) expect([canSuspend(row({state})), canLift(row({state}))]).toEqual([true, false]);
    expect([canSuspend(row({state: "suspended"})), canLift(row({state: "suspended"}))]).toEqual([false, true]);
    expect(canSuspend(row({state: "released"}))).toBe(false);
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
