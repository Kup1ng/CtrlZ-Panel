import {describe, expect, it} from "vitest";

import {
  canZoom,
  changeOf,
  fractionOfStep,
  fullSpan,
  fullView,
  isFullView,
  mapLevel,
  moveHandle,
  placeHandle,
  spanBetween,
  stepAtFraction,
  viewEdges,
  zoomView,
} from "./model.ts";
import {mockSeries} from "./mock.ts";

describe("changeOf", () => {
  it("says up, down and same against the previous period", () => {
    expect(changeOf(120, 100)).toEqual({kind: "up", fraction: 0.2});
    expect(changeOf(80, 100)).toEqual({kind: "down", fraction: 0.2});
    expect(changeOf(100, 100)).toEqual({kind: "same", fraction: 0});
    expect(changeOf(0, 0)).toEqual({kind: "same", fraction: 0});
  });
  it("has no baseline when the previous period is unknown or empty, and never divides by zero", () => {
    expect(changeOf(5, null).kind).toBe("none");
    expect(changeOf(5, 0).kind).toBe("none");
    expect(Number.isFinite(changeOf(5, 0).fraction)).toBe(true);
  });
  it("does not call a thousandth of a percent a trend", () => {
    expect(changeOf(1_000_001, 1_000_000).kind).toBe("same");
  });
});

describe("zoom to step edges", () => {
  it("maps a position to a step for a line (points on the edges) and for bars (one band each)", () => {
    expect(stepAtFraction(0, 10, "line")).toBe(0);
    expect(stepAtFraction(1, 10, "line")).toBe(9);
    expect(stepAtFraction(0.5, 11, "line")).toBe(5);
    expect(stepAtFraction(0.99, 10, "bars")).toBe(9);
    expect(stepAtFraction(0.1, 10, "bars")).toBe(1);
    expect(stepAtFraction(-3, 10, "bars")).toBe(0);
    expect(stepAtFraction(7, 10, "bars")).toBe(9);
    expect(stepAtFraction(Number.NaN, 10, "line")).toBe(0);
  });
  it("is the inverse of that for the centre of a step", () => {
    for (const mode of ["line", "bars"] as const) {
      for (let i = 0; i < 12; i++) expect(stepAtFraction(fractionOfStep(i, 12, mode), 12, mode)).toBe(i);
    }
  });
  it("orders a drag in either direction and keeps at least two steps", () => {
    expect(spanBetween(7, 3, 24)).toEqual({start: 3, end: 7});
    expect(spanBetween(4, 4, 24)).toEqual({start: 4, end: 5});
    expect(spanBetween(23, 23, 24)).toEqual({start: 22, end: 23});
    expect(spanBetween(-5, 99, 24)).toEqual({start: 0, end: 23});
  });
  it("moves a handle and stops one step short of the other", () => {
    const span = {start: 2, end: 5};
    expect(moveHandle(span, "start", 1, 10)).toEqual({start: 3, end: 5});
    expect(moveHandle(span, "start", 9, 10)).toEqual({start: 4, end: 5});
    expect(moveHandle(span, "start", -9, 10)).toEqual({start: 0, end: 5});
    expect(moveHandle(span, "end", 9, 10)).toEqual({start: 2, end: 9});
    expect(moveHandle(span, "end", -9, 10)).toEqual({start: 2, end: 3});
    expect(placeHandle(span, "end", 7, 10)).toEqual({start: 2, end: 7});
  });
  it("can zoom only to a span narrower than the view, and zooms in steps of the base data", () => {
    expect(canZoom(fullSpan(10), 10)).toBe(false);
    expect(canZoom({start: 1, end: 9}, 10)).toBe(true);
    const view = zoomView({from: 10, to: 29}, {start: 2, end: 6});
    expect(view).toEqual({from: 12, to: 16});
    expect(isFullView(view, 30)).toBe(false);
    expect(isFullView(fullView(30), 30)).toBe(true);
  });
  it("reports the edges of a zoomed view: the start of its first step and the end of its last", () => {
    const hour = 3_600_000;
    const points = mockSeries(24, hour);
    expect(viewEdges(points, {from: 3, to: 5}, hour)).toEqual({from: points[3]!.t, to: points[5]!.t + hour});
    expect(viewEdges(points, {from: 30, to: 40}, hour)).toBeNull();
  });
});

describe("mapLevel", () => {
  it("is 0 without data and 1 to 5 otherwise, with the largest country at 5", () => {
    expect(mapLevel(0, 100)).toBe(0);
    expect(mapLevel(5, 0)).toBe(0);
    expect(mapLevel(100, 100)).toBe(5);
    expect(mapLevel(1, 10_000)).toBe(1);
    expect(mapLevel(25, 100)).toBeGreaterThan(1);
  });
});
