import {describe, expect, it} from "vitest";

import {canApprove, canLift, canSuspend, canUnapprove, ipv4Prefix, outcomeCounts, toggleSelected} from "./claimParts.ts";

const row = (over: Partial<Parameters<typeof canApprove>[0]> = {}) => ({cidr: "203.0.113.0/24", state: "pending_proof" as const, approved_by_admin: false, ...over});

describe("which act a claim row offers", () => {
  it("reads the prefix of an IPv4 range and nothing else", () => {
    expect(ipv4Prefix("203.0.113.0/24")).toBe(24);
    expect(ipv4Prefix("203.0.113.7")).toBe(32);
    expect(ipv4Prefix("2001:db8::/32")).toBeNull();
    expect(ipv4Prefix("nonsense")).toBeNull();
  });

  it("approves a /24 or narrower IPv4 claim that is not proven, and not a wider one or an IPv6 one", () => {
    expect(canApprove(row())).toBe(true);
    expect(canApprove(row({cidr: "203.0.113.0/28"}))).toBe(true);
    expect(canApprove(row({cidr: "203.0.0.0/16"}))).toBe(false);
    expect(canApprove(row({cidr: "2001:db8::/48"}))).toBe(false);
  });

  it("does not approve twice, a proven claim, or a suspended one", () => {
    expect(canApprove(row({approved_by_admin: true}))).toBe(false);
    expect(canApprove(row({state: "active", proven_at: "2026-12-01T00:00:00Z"}))).toBe(false);
    expect(canApprove(row({state: "active"}))).toBe(true);
    expect(canApprove(row({state: "suspended"}))).toBe(false);
    expect(canApprove(row({state: "released"}))).toBe(false);
  });

  it("clears an approval until the claim is proven", () => {
    expect(canUnapprove(row({approved_by_admin: true}))).toBe(true);
    expect(canUnapprove(row({approved_by_admin: true, state: "active", proven_at: "2026-12-01T00:00:00Z"}))).toBe(false);
    expect(canUnapprove(row())).toBe(false);
  });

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
