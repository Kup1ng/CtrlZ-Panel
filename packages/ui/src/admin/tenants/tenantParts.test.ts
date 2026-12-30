import {describe, expect, it} from "vitest";

import {belowUsage, erasureHasUser, erasureOpen, erasureSteps, limitLevel, meterFraction, parseRange, phoneMatches, recentPresses, resetWithoutSms, tenantActions, undeleteHolds, undeleteNeedsActivation} from "./tenantParts.ts";

const security = {password_set: true, totp_enabled: false, live_passkeys: 0, enforce_passkey: false, live_sessions: 0, live_api_tokens: 0};
const NOW = Date.parse("2026-12-12T10:00:00Z");

describe("the hold the undelete dialog warns of", () => {
  const erasure = {requested_at: "2026-12-12T09:00:00Z", keep_analytics: false};

  // Catches: the warning shown for every account (the server lets an admin act on a never-used one it deleted), or for none.
  it("is warned of unless an admin deleted an account nobody had signed in to", () => {
    expect(undeleteHolds({erasure: {...erasure, requested_by: "admin"}})).toBe(false);
    expect(undeleteHolds({erasure: {...erasure, requested_by: "user"}})).toBe(true);
    expect(undeleteHolds({erasure: {...erasure, requested_by: "admin"}, last_login_at: "2026-12-10T09:00:00Z"})).toBe(true);
  });

  // Catches: the sentence about activation shown for an account that comes back active, or for one that no hold is on.
  it("says that nothing works before activation only for a held account that comes back suspended", () => {
    const held = {requested_by: "user" as const, ...erasure};
    expect(undeleteNeedsActivation({erasure: {...held, returns_suspended: true}})).toBe(true);
    expect(undeleteNeedsActivation({erasure: held})).toBe(false);
    expect(undeleteNeedsActivation({erasure: {...erasure, requested_by: "admin", returns_suspended: true}})).toBe(false);
    expect(undeleteNeedsActivation({erasure: {...erasure, requested_by: "admin", returns_suspended: true}, last_login_at: "2026-12-10T09:00:00Z"})).toBe(true);
  });
});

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

  it("a deleting account is read only, except a deletion that can still be taken back, whoever asked for it", () => {
    const deleting = {status: "deleting" as const, security};
    const none = tenantActions(deleting, NOW);
    expect(Object.values(none).some(Boolean)).toBe(false);

    const own = {requested_at: "2026-12-12T09:00:00Z", keep_analytics: false};
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "admin", undo_until: "2026-12-13T09:00:00Z"}}, NOW).undelete).toBe(true);
    // The user's own deletion is offered too (catches: the old admin-only condition put back).
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "user", undo_until: "2026-12-19T09:00:00Z"}}, NOW).undelete).toBe(true);
    // A window that has passed, and a deletion the server sends no window for (the erasure has begun), have no undo.
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "admin", undo_until: "2026-12-12T09:59:59Z"}}, NOW).undelete).toBe(false);
    expect(tenantActions({...deleting, erasure: {...own, requested_by: "user"}}, NOW).undelete).toBe(false);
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

describe("a change of number on a user's page", () => {
  const waiting = {id: "0190b3c2-0000-7000-8000-000000000001", new_phone_masked: "+98912***0002", requested_at: "2026-12-12T09:00:00Z", apply_after: "2026-12-15T09:00:00Z"};

  // Catches: the button offered for a suspended account or while the user holds an admin's password, which the server refuses.
  it("is offered for an active account whose user chose their own password", () => {
    expect(tenantActions({status: "active", security}, NOW).changePhone).toBe(true);
    expect(tenantActions({status: "suspended", security}, NOW).changePhone).toBe(false);
    expect(tenantActions({status: "active", security: {...security, one_time_password_expires_at: "2026-12-14T00:00:00Z"}}, NOW).changePhone).toBe(false);
  });

  // Catches: a second request, a reset or a re-issue offered while a change waits, or the unlock and hold buttons turned off with them.
  it("turns the reset, the re-issue and a second request off while one waits, and offers the cancel", () => {
    const a = tenantActions({status: "active", security: {...security, one_time_password_expires_at: "2026-12-14T00:00:00Z"}, phone_change: waiting}, NOW);
    expect([a.changePhone, a.resetSignIn, a.reissue, a.cancelPhone]).toEqual([false, false, false, true]);
    expect(a.reset).toBe(true);
    const idle = tenantActions({status: "active", security}, NOW);
    expect([idle.resetSignIn, idle.cancelPhone]).toEqual([true, false]);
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

describe("the range an admin adds (p7-admin-ops 6.5)", () => {
  it("takes a canonical IPv4 prefix from /24 to /32 and nothing else", () => {
    expect(parseRange("203.0.113.0/24")).toEqual({ok: true, address: 0xcb007100, bits: 24});
    expect(parseRange(" 203.0.113.7/32 ")).toMatchObject({ok: true, bits: 32});
    // A first octet of 128 or more must stay positive: a signed word would make the host-bit test pass for the wrong reason.
    expect(parseRange("200.0.0.128/25")).toMatchObject({ok: true, bits: 25});
    for (const text of ["", "203.0.113.5/24", "203.0.112.0/23", "203.0.113.0/33", "203.0.113.0", "203.0.113/24", "2001:db8::/32", "203.0.113.0/024", "203.00.113.0/24", "256.0.0.0/24", "203.0.113.0/24 x"]) {
      expect(parseRange(text)).toEqual({ok: false});
    }
  });

  const EP = "00000000-0000-4000-8000-0000000a2001";
  const NOW = Date.parse("2026-12-12T10:00:00Z");
  const press = (over: Record<string, unknown>) => ({id: "c", endpoint_id: EP, cidr: "203.0.113.9/32", state: "active", source: "link", proven_at: "2026-12-12T09:00:00Z", ...over});
  const view = (...claims: Record<string, unknown>[]) => ({claims}) as unknown as Parameters<typeof recentPresses>[0];

  it("counts a link press inside the range from the last 24 hours, with the edge on the 24 hours", () => {
    expect(recentPresses(view(press({id: "in", proven_at: "2026-12-11T10:00:01Z"})), EP, "203.0.113.0/24", NOW).map((c) => c.id)).toEqual(["in"]);
    expect(recentPresses(view(press({proven_at: "2026-12-11T09:59:59Z"})), EP, "203.0.113.0/24", NOW)).toEqual([]);
  });

  // Catches: a lower bound on the age (`age >= 0`), which drops a press made after the page read the clock.
  it("counts a press that is later than the time the page read", () => {
    expect(recentPresses(view(press({id: "later", proven_at: "2026-12-12T10:05:00Z"})), EP, "203.0.113.0/24", NOW).map((c) => c.id)).toEqual(["later"]);
  });

  it("leaves out what the function would not count: another Endpoint, a press outside the range, a range claim, a claim that is not active or not from a press", () => {
    const claims = [
      press({id: "other-endpoint", endpoint_id: "00000000-0000-4000-8000-0000000a2002"}),
      press({id: "outside", cidr: "203.0.114.9/32"}),
      press({id: "range", cidr: "203.0.113.0/25"}),
      press({id: "suspended", state: "suspended"}),
      press({id: "manual", source: "manual"}),
      press({id: "unproven", proven_at: undefined}),
    ];
    expect(recentPresses(view(...claims), EP, "203.0.113.0/24", NOW)).toEqual([]);
    expect(recentPresses(view(press({})), EP, "not a range", NOW)).toEqual([]);
  });
});

// p1-auth 12.5: with no SMS a reset the server answers `use_forgot_password` has no way out, so the dialog stops it beforehand.
// Catches: a reset offered that can only fail, and one the server would accept that the dialog refuses.
describe("the resets that lead nowhere with no SMS", () => {
  const past = "2026-12-12T09:00:00Z";
  const later = "2026-12-13T09:00:00Z";
  const withTotp = {...security, totp_enabled: true};

  it("a password reset of a user with a password of their own and no authenticator", () => {
    expect(resetWithoutSms("password", security, NOW)).toBe("noSecondFactor");
    expect(resetWithoutSms("password", {...security, live_passkeys: 2}, NOW)).toBe("noSecondFactor");
    expect(resetWithoutSms("password", withTotp, NOW)).toBeNull();
  });

  it("but not while the password is an admin's one-time one, which is issued again, unless passkeys are enforced", () => {
    expect(resetWithoutSms("password", {...security, one_time_password_expires_at: later}, NOW)).toBeNull();
    expect(resetWithoutSms("password", {...security, one_time_password_expires_at: later, enforce_passkey: true}, NOW)).toBe("noSecondFactor");
  });

  it("an authenticator reset once a one-time password has run out", () => {
    expect(resetWithoutSms("totp", {...withTotp, one_time_password_expires_at: past}, NOW)).toBe("passwordInstead");
    expect(resetWithoutSms("totp", {...withTotp, one_time_password_expires_at: later}, NOW)).toBeNull();
    expect(resetWithoutSms("totp", withTotp, NOW)).toBeNull();
    expect(resetWithoutSms("passkeys", security, NOW)).toBeNull();
  });
});
