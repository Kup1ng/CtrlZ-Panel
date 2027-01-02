// @vitest-environment jsdom
import {noteServerDate, resetServerClock} from "@ctrlz/api-client/serverClock.ts";
import {act, cleanup, renderHook} from "@testing-library/react";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import {useDisabledNow} from "./useDisabledNow.ts";

// T-401-screens-1: "disabled" is judged against the clock, and the word goes when the pause ends, with nothing read again.

const START = Date.parse("2026-12-23T10:00:00Z");
const at = (ms: number) => new Date(START + ms).toISOString();
const pass = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)));

beforeEach(() => {
  vi.useFakeTimers({now: START});
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  resetServerClock();
});

describe("useDisabledNow", () => {
  // Fails if presence of the value is what counts.
  it("says no for none and for a pause that has ended", () => {
    expect(renderHook(() => useDisabledNow(undefined)).result.current).toBe(false);
    expect(renderHook(() => useDisabledNow(at(-1000))).result.current).toBe(false);
  });

  // Fails without the timer: the value on screen does not change when the pause ends.
  it("turns off by itself when the pause ends", async () => {
    const {result} = renderHook(() => useDisabledNow(at(60_000)));
    expect(result.current).toBe(true);
    await pass(59_000);
    expect(result.current).toBe(true);
    await pass(2_000);
    expect(result.current).toBe(false);
  });

  // Fails if the timer is armed only for an end that is still ahead: the hook's clock is older than the value that arrives, so it would
  // say "disabled" for good.
  it("turns off for an end that arrives already past the clock but after the hook last read it", async () => {
    const {result, rerender} = renderHook(({until}: {until?: string}) => useDisabledNow(until), {initialProps: {}});
    await pass(10 * 60_000);
    rerender({until: at(60_000)});
    await pass(1_000);
    expect(result.current).toBe(false);
  });

  // Fails if the end is judged on the device's clock, or the timer is armed from it: ten minutes ahead of the server, a five minute
  // pause reads as over the moment it starts; ten minutes behind, it reads as on for ten minutes too long.
  it.each([
    ["ahead of", -10 * 60_000],
    ["behind", 10 * 60_000],
  ])("judges the end on the server's time when the device is %s it", async (_name, serverMinusDevice) => {
    noteServerDate(new Date(START + serverMinusDevice).toUTCString(), START);
    const {result} = renderHook(() => useDisabledNow(at(serverMinusDevice + 5 * 60_000)));
    expect(result.current).toBe(true);
    await pass(4 * 60_000);
    expect(result.current).toBe(true);
    await pass(2 * 60_000);
    expect(result.current).toBe(false);
  });

  // A timer holds at most about 24.8 days (S2-r3-4): a longer pause is waited out in parts.
  it("waits out a pause longer than one timer", async () => {
    const day = 86_400_000;
    const {result} = renderHook(() => useDisabledNow(at(40 * day)));
    await pass(30 * day);
    expect(result.current).toBe(true);
    await pass(11 * day);
    expect(result.current).toBe(false);
  });
});
