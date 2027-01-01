import {describe, expect, it} from "vitest";

import {AGG_MONTHS, deleteNeeds, parseAggMonths, parseRawDays, RAW_DAYS, retentionChanged, retentionDecreases} from "./dataModel.ts";

const stored = {raw_days: 7, aggregate_months: 6} as const;

describe("retention values", () => {
  it("offer the four values of each select and refuse any other", () => {
    expect([...RAW_DAYS]).toEqual([1, 3, 7, 30]);
    expect([...AGG_MONTHS]).toEqual([1, 3, 6, 12]);
    expect(parseRawDays("30")).toBe(30);
    expect(parseRawDays("2")).toBeNull();
    expect(parseAggMonths("12")).toBe(12);
    expect(parseAggMonths("")).toBeNull();
  });

  it("asks for the tick when either value goes down, and only then", () => {
    expect(retentionDecreases(stored, {raw_days: 3, aggregate_months: 6})).toBe(true);
    expect(retentionDecreases(stored, {raw_days: 7, aggregate_months: 3})).toBe(true);
    // One up and one down is a decrease: the one that went down hides data.
    expect(retentionDecreases(stored, {raw_days: 30, aggregate_months: 1})).toBe(true);
    expect(retentionDecreases(stored, {raw_days: 30, aggregate_months: 12})).toBe(false);
    expect(retentionDecreases(stored, stored)).toBe(false);
  });

  it("knows a pair that is the stored one", () => {
    expect(retentionChanged(stored, {raw_days: 7, aggregate_months: 6})).toBe(false);
    expect(retentionChanged(stored, {raw_days: 7, aggregate_months: 12})).toBe(true);
  });
});

describe("Delete Account fields", () => {
  it("asks for the password and the code only when the account has them", () => {
    expect(deleteNeeds({user: {has_password: true}, security: {totp_enabled: true}})).toEqual({password: true, totp: true});
    expect(deleteNeeds({user: {has_password: false}, security: {totp_enabled: false}})).toEqual({password: false, totp: false});
  });
});
