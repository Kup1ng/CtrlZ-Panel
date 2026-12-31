import type {Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import type {PreviewItem} from "@ctrlz/api-client/hooks/preview.ts";
import {endpointFixture, previewResultFixture, uid} from "@ctrlz/api-client/testing/screenFixtures.ts";
import {describe, expect, it} from "vitest";

import {canAddRule, chartPoints, decidedByOwn, isPartial, matchItems, noChange, previewAccess, qtypeLabel, sortItems, windowAfterRefusal, windowsAfterRefusal} from "./previewModel.ts";

const HOME = uid("pr", 1);
const ep = (n: number, over: Partial<Endpoint> = {}) => endpointFixture(n, {profile_id: uid("pr", 9), ...over});

describe("previewAccess (T-147, T-153)", () => {
  it("applies at once when the profile has no Endpoint, and says nothing about it", () => {
    expect(previewAccess(HOME, 0, [])).toEqual({ask: false, note: false});
    expect(previewAccess(HOME, 0, undefined)).toEqual({ask: false, note: false});
  });

  it("asks for a preview while the Endpoints are not read, so a choice is never applied unseen", () => {
    expect(previewAccess(HOME, 2, undefined)).toEqual({ask: true, note: false});
  });

  it("asks when an Endpoint of the profile is Full, as its first or its second profile", () => {
    expect(previewAccess(HOME, 1, [ep(1, {profile_id: HOME, analytics_level: "full"})]).ask).toBe(true);
    expect(previewAccess(HOME, 1, [ep(1, {profile2_id: HOME, analytics_level: "full"})]).ask).toBe(true);
  });

  it("applies at once, with the note, when the profile has Endpoints and none is Full", () => {
    const levels = [ep(1, {profile_id: HOME, analytics_level: "some"}), ep(2, {profile_id: HOME, analytics_level: "none"})];
    expect(previewAccess(HOME, 2, levels)).toEqual({ask: false, note: true});
  });

  it("ignores a Full Endpoint of another profile", () => {
    expect(previewAccess(HOME, 1, [ep(1, {analytics_level: "full"}), ep(2, {profile_id: HOME, analytics_level: "some"})])).toEqual({ask: false, note: true});
  });
});

describe("the list", () => {
  const item = (name: string, queries: number, qtype = 1): PreviewItem => ({
    name,
    qtype,
    queries,
    before: {action: "bypass", stage: "default"},
    after: {action: "block", stage: "filter"},
    approximate: false,
  });
  const items = [item("b.example", 10), item("a.example", 10), item("c.example", 99), item("c.example", 5, 28)];

  it("sorts by queries with the name as the tie, or by name then type", () => {
    expect(sortItems(items, "queries").map((i) => `${i.name}:${i.qtype}`)).toEqual(["c.example:1", "a.example:1", "b.example:1", "c.example:28"]);
    expect(sortItems(items, "name").map((i) => `${i.name}:${i.qtype}`)).toEqual(["a.example:1", "b.example:1", "c.example:1", "c.example:28"]);
    expect(items[0]!.name).toBe("b.example"); // the input is not changed
  });

  it("matches a part of the name in any case, or a whole record type", () => {
    expect(matchItems(items, "").length).toBe(4);
    expect(matchItems(items, " A.EXA ").map((i) => i.name)).toEqual(["a.example"]);
    expect(matchItems(items, "aaaa").map((i) => i.qtype)).toEqual([28]);
    expect(matchItems(items, "nothing")).toEqual([]);
  });

  it("names the record types people know and numbers the others", () => {
    expect(qtypeLabel(1)).toBe("A");
    expect(qtypeLabel(28)).toBe("AAAA");
    expect(qtypeLabel(65)).toBe("HTTPS");
    expect(qtypeLabel(999)).toBe("TYPE999");
  });

  it("offers Add rule only for a name that can be a rule: not one with an escaped byte, not the root", () => {
    expect(canAddRule({name: "ads.example"})).toBe(true);
    expect(canAddRule({name: "a\\195\\164.example"})).toBe(false);
    expect(canAddRule({name: ""})).toBe(false);
  });
});

describe("the result", () => {
  it("turns the series from seconds to milliseconds for the chart", () => {
    expect(chartPoints([{t: 1_764_000_000, queries: 5}])).toEqual([{t: 1_764_000_000_000, queries: 5}]);
  });

  it("is partial when coverage has a reason, and has no change when no name moved", () => {
    expect(isPartial(previewResultFixture())).toBe(false);
    expect(isPartial(previewResultFixture({reasons: ["level"]}))).toBe(true);
    expect(noChange(previewResultFixture({changed: 0, items: []}))).toBe(true);
    expect(noChange(previewResultFixture())).toBe(false);
  });

  it("knows the stages where something of the profile's own decides", () => {
    expect(decidedByOwn({action: "block", stage: "rule"})).toBe(true);
    expect(decidedByOwn({action: "block", stage: "service"})).toBe(true);
    expect(decidedByOwn({action: "block", stage: "filter"})).toBe(false);
  });
});

describe("the period after a refusal (p5 9.1: at most min(7, raw retention) days)", () => {
  it("offers everything until the API refuses a period", () => {
    expect(windowsAfterRefusal([1, 3, 7], null)).toEqual([1, 3, 7]);
  });
  it("drops the refused period and the longer ones", () => {
    expect(windowsAfterRefusal([1, 3, 7], 7)).toEqual([1, 3]);
    expect(windowsAfterRefusal([1, 3, 7], 3)).toEqual([1]);
  });
  it("selects the longest period that is left", () => {
    expect(windowAfterRefusal([1, 3, 7], 7)).toBe(3);
    expect(windowAfterRefusal([1, 3, 7], 3)).toBe(1);
  });
  it("keeps the shortest when nothing shorter is left, so the picker is never empty", () => {
    expect(windowsAfterRefusal([1, 3, 7], 1)).toEqual([1]);
    expect(windowAfterRefusal([1, 3, 7], 1)).toBe(1);
  });
});
