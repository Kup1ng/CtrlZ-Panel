// @vitest-environment jsdom
import {act, cleanup, render} from "@testing-library/react";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import {LiveStatus} from "./LiveStatus.tsx";

// The region's box appears with its text 120 ms after it is inserted and pushes the button under it down. A form that
// enables its button from the data alone offered it during that gap, and a press that met the jump went to what had moved
// under the pointer (the flaky Confirm of the registration card). So the region says when it is filled.
describe("LiveStatus tells when its text is on screen", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it("is empty and reports nothing until the delay has passed, then reports true", () => {
    const seen: boolean[] = [];
    const view = render(
      <LiveStatus testId="panel" onFilledChange={(filled) => seen.push(filled)}>
        <span>numbers</span>
      </LiveStatus>,
    );
    expect(view.getByTestId("panel").textContent).toBe("");
    act(() => void vi.advanceTimersByTime(119));
    expect(seen).toEqual([]);
    act(() => void vi.advanceTimersByTime(1));
    expect(view.getByTestId("panel").textContent).toBe("numbers");
    expect(seen).toEqual([true]);
  });

  it("reports false when the region goes away, so the next one starts from not shown", () => {
    const seen: boolean[] = [];
    const view = render(
      <LiveStatus onFilledChange={(filled) => seen.push(filled)}>
        <span>numbers</span>
      </LiveStatus>,
    );
    act(() => void vi.advanceTimersByTime(200));
    view.unmount();
    expect(seen).toEqual([true, false]);
  });
});
