import {describe, expect, it} from "vitest";

import {belowUsage, erasureHasUser, erasureOpen, erasureSteps, limitLevel, meterFraction, phoneMatches, tenantActions} from "./tenantParts.ts";

const security = {password_set: true, totp_enabled: false, live_passkeys: 0, enforce_passkey: false, live_sessions: 0, live_api_tokens: 0};
const NOW = Date.parse("2026-12-12T10:00:00Z");

describe("the actions a user's page offers", () => {
  it("an active account may be suspended and not activated", () => {
    const a = tenantActions({status: "active", security}, NOW);
    expect(a.suspend).toBe(true);
    expect(a.activate).toBe(false);
    expect(a.delete && a.reset && a.logout && a.plan && a.caps).toBe(true);
  });

  it("a suspended account may be activated and not suspended again", () => {
    const a = tenantActions({status: "suspended", security}, NOW);
    expect([a.suspend, a.activate]).toEqual([false, true]);
  });

  it("a deleting account is read only, except an admin's own deletion that can still be taken back", () => {
    const deleting = {status: "deleting" as const, security};
    const none = tenantActions(deleting, NOW);
    expect(Object.values(none).some(Boolean)).toBe(false);

    const own = {requested_at: "2026-12-12T09:00:00Z", keep_analytics: false};
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "admin", undo_until: "2026-12-13T09:00:00Z"}}, NOW).undelete).toBe(true);
    // An undo window that has passed, and a deletion the user asked for, have no undo.
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "admin", undo_until: "2026-12-12T09:59:59Z"}}, NOW).undelete).toBe(false);
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "user", undo_until: "2026-12-13T09:00:00Z"}}, NOW).undelete).toBe(false);
    // And a live account never offers the undo, whatever the row says.
    expect(tenantActions({status: "active", security, erasure: {...own, requested_by: "admin", undo_until: "2026-12-13T09:00:00Z"}}, NOW).undelete).toBe(false);
  });

  it("re-issue is offered for an admin-issued password and not for a user who holds a second factor", () => {
    const withOtp = {...security, one_time_password_expires_at: "2026-12-14T00:00:00Z"};
    expect(tenantActions({status: "active", security: withOtp}, NOW).reissue).toBe(true);
    expect(tenantActions({status: "active", security}, NOW).reissue).toBe(false);
    expect(tenantActions({status: "active", security: {...withOtp, totp_enabled: true}}, NOW).reissue).toBe(false);
  });
});

describe("a limit against its use", () => {
  it("warns from 80 percent and says over past the limit", () => {
    expect(limitLevel(10, undefined)).toBe("none");
    expect(limitLevel(10, 7)).toBe("ok");
    expect(limitLevel(10, 8)).toBe("warn");
    expect(limitLevel(10, 10)).toBe("warn");
    expect(limitLevel(10, 11)).toBe("over");
  });

  it("a limit of zero is over as soon as anything is used, and ok when nothing is", () => {
    expect(limitLevel(0, 0)).toBe("ok");
    expect(limitLevel(0, 1)).toBe("over");
    expect(meterFraction(0, 1)).toBe(1);
    expect(meterFraction(0, 0)).toBe(0);
  });

  it("a meter never draws past full", () => {
    expect(meterFraction(10, 25)).toBe(1);
    expect(meterFraction(10, 5)).toBe(0.5);
    expect(meterFraction(10, undefined)).toBe(0);
  });

  it("marks a limit that is lower than what is used, and never a limit that is the plan's own (null)", () => {
    expect(belowUsage(3, {key: "max_profiles", limit: 5, custom: false, used: 4})).toBe(true);
    expect(belowUsage(4, {key: "max_profiles", limit: 5, custom: false, used: 4})).toBe(false);
    expect(belowUsage(null, {key: "max_profiles", limit: 5, custom: false, used: 4})).toBe(false);
    expect(belowUsage(1, {key: "max_rules_per_request", limit: 500, custom: false})).toBe(false);
  });
});

describe("the steps of an erasure", () => {
  it("runs nodes, purge, analytics, done and carries each time that exists", () => {
    const steps = erasureSteps({nodes_cleared_at: "2026-12-12T08:00:00Z", purged_at: undefined, analytics_masked_at: undefined, done_at: undefined});
    expect(steps.map((s) => s.id)).toEqual(["nodes", "purge", "analytics", "done"]);
    expect(steps.map((s) => s.at !== undefined)).toEqual([true, false, false, false]);
  });

  it("is open until it is done or taken back", () => {
    expect(erasureOpen({})).toBe(true);
    expect(erasureOpen({done_at: "2026-12-12T08:00:00Z"})).toBe(false);
    expect(erasureOpen({undone_at: "2026-12-12T08:00:00Z"})).toBe(false);
  });

  it("has a user page until the purge, and again once it is taken back", () => {
    expect(erasureHasUser({})).toBe(true);
    expect(erasureHasUser({purged_at: "2026-12-12T08:00:00Z"})).toBe(false);
    expect(erasureHasUser({purged_at: "2026-12-12T08:00:00Z", done_at: "2026-12-12T09:00:00Z"})).toBe(false);
    expect(erasureHasUser({undone_at: "2026-12-12T08:00:00Z"})).toBe(true);
  });
});

describe("the number typed to confirm a deletion", () => {
  it("matches the account's number in any spelling and nothing else", () => {
    expect(phoneMatches("09120001001", "+989120001001")).toBe(true);
    expect(phoneMatches("+98 912 000 1001", "+989120001001")).toBe(true);
    expect(phoneMatches("9120001001", "+989120001001")).toBe(true);
    expect(phoneMatches("09120001002", "+989120001001")).toBe(false);
    expect(phoneMatches("", "+989120001001")).toBe(false);
  });

  it("reads Persian and Arabic-Indic digits and the 0098 spelling", () => {
    expect(phoneMatches("۰۹۱۲۰۰۰۱۰۰۱", "+989120001001")).toBe(true);
    expect(phoneMatches("٠٩١٢٠٠٠١٠٠١", "+989120001001")).toBe(true);
    expect(phoneMatches("00989120001001", "+989120001001")).toBe(true);
    expect(phoneMatches("0098 912 000 1002", "+989120001001")).toBe(false);
  });
});
