import {describe, expect, it} from "vitest";

import {backupTone, objectsInOrder, rehearsalLate, usedFraction} from "./backupParts.ts";

describe("the backup state", () => {
  it("reads green for ok, amber for a warning and red for a failure", () => {
    expect(backupTone("ok")).toBe("success");
    expect(backupTone("never_run")).toBe("default");
    expect(["late", "no_off_site", "no_recipient"].map((s) => backupTone(s as never))).toEqual(["warning", "warning", "warning"]);
    expect(["gap", "failed", "audit_chain_broken", "reading_failed"].map((s) => backupTone(s as never))).toEqual(["danger", "danger", "danger", "danger"]);
  });

  it("measures the disk only when both numbers are there", () => {
    expect(usedFraction({free_bytes: 25, total_bytes: 100})).toBe(0.75);
    expect(usedFraction({free_bytes: 25})).toBeNull();
    expect(usedFraction({free_bytes: 25, total_bytes: 0})).toBeNull();
    expect(usedFraction({free_bytes: 200, total_bytes: 100})).toBe(0);
  });

  it("is late after the due date and not before, and unknown without one", () => {
    const now = Date.parse("2026-12-12T00:00:00Z");
    expect(rehearsalLate({rehearsal_due_at: "2026-12-11T00:00:00Z"}, now)).toBe(true);
    expect(rehearsalLate({rehearsal_due_at: "2026-12-13T00:00:00Z"}, now)).toBe(false);
    expect(rehearsalLate({}, now)).toBe(false);
  });

  it("puts the objects in the fixed order and keeps the newest of a kind", () => {
    expect(objectsInOrder([{kind: "secrets"}, {kind: "wal"}, {kind: "base"}, {kind: "wal"}]).map((o) => o.kind)).toEqual(["base", "wal", "secrets"]);
  });
});
