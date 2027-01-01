// @vitest-environment jsdom
import {act, cleanup, renderHook} from "@testing-library/react";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import {GIVE_UP_MS, SLOW_MS, useRunClock} from "./useRunClock.ts";

// The two clocks of a Domain Test run (C6-r1-1, C6-r1-4): a test that has ended is never given up on, and one the page has not seen end is
// read once more before the page says it stopped.

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const run = (id: string | undefined, ended: boolean, readOnce: () => Promise<boolean>, onGiveUp: (id: string) => void) =>
  renderHook((p: {id: string | undefined; ended: boolean}) => useRunClock(p.id, p.ended, readOnce, onGiveUp), {initialProps: {id, ended}});

describe("useRunClock", () => {
  it("says slow after 3 s and gives up at 12 s when the last read still shows no end", async () => {
    const readOnce = vi.fn(async () => false);
    const onGiveUp = vi.fn();
    const {result} = run("run-1", false, readOnce, onGiveUp);
    expect(result.current.slow).toBe(false);
    await act(async () => void (await vi.advanceTimersByTimeAsync(SLOW_MS)));
    expect(result.current.slow).toBe(true);
    await act(async () => void (await vi.advanceTimersByTimeAsync(GIVE_UP_MS - SLOW_MS)));
    expect(readOnce).toHaveBeenCalledTimes(1);
    expect(onGiveUp).toHaveBeenCalledTimes(1);
    expect(onGiveUp).toHaveBeenCalledWith("run-1");
  });

  it("does not give up on a test that ended before the 12 s, however long the result stays on the page", async () => {
    const readOnce = vi.fn(async () => true);
    const onGiveUp = vi.fn();
    const {rerender} = run("run-1", false, readOnce, onGiveUp);
    await act(async () => void (await vi.advanceTimersByTimeAsync(1_000)));
    rerender({id: "run-1", ended: true});
    await act(async () => void (await vi.advanceTimersByTimeAsync(60_000)));
    expect(onGiveUp).not.toHaveBeenCalled();
    expect(readOnce).not.toHaveBeenCalled();
  });

  it("reads once more at 12 s and does not give up when that read finds the test ended (a tab that was hidden)", async () => {
    const readOnce = vi.fn(async () => true);
    const onGiveUp = vi.fn();
    run("run-1", false, readOnce, onGiveUp);
    await act(async () => void (await vi.advanceTimersByTimeAsync(GIVE_UP_MS + 100)));
    expect(readOnce).toHaveBeenCalledTimes(1);
    expect(onGiveUp).not.toHaveBeenCalled();
  });

  it("gives up when the last read fails", async () => {
    const onGiveUp = vi.fn();
    run(
      "run-1",
      false,
      async () => {
        throw new Error("offline");
      },
      onGiveUp,
    );
    await act(async () => void (await vi.advanceTimersByTimeAsync(GIVE_UP_MS + 100)));
    expect(onGiveUp).toHaveBeenCalledTimes(1);
    expect(onGiveUp).toHaveBeenCalledWith("run-1");
  });

  it("starts both clocks again for a new run and forgets the old one", async () => {
    const onGiveUp = vi.fn();
    const {result, rerender} = run("run-1", false, async () => false, onGiveUp);
    await act(async () => void (await vi.advanceTimersByTimeAsync(SLOW_MS)));
    expect(result.current.slow).toBe(true);
    rerender({id: "run-2", ended: false});
    expect(result.current.slow).toBe(false);
    await act(async () => void (await vi.advanceTimersByTimeAsync(GIVE_UP_MS - 1_000)));
    expect(onGiveUp).not.toHaveBeenCalled();
    await act(async () => void (await vi.advanceTimersByTimeAsync(2_000)));
    expect(onGiveUp).toHaveBeenCalledTimes(1);
    expect(onGiveUp).toHaveBeenCalledWith("run-2");
  });
});
