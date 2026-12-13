// @vitest-environment jsdom
import {act, cleanup, renderHook, waitFor} from "@testing-library/react";
import {NO_LOG_FILTERS} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

// The stream and the presence clock are the two seams of the hook; everything else in it is the real code.
const run = vi.hoisted(() => vi.fn());
const present = vi.hoisted(() => ({value: true}));

vi.mock("@ctrlz/api-client/analyticsStream.ts", () => ({runLogStream: run}));
vi.mock("@ctrlz/api-client/activity.ts", () => ({
  isUserPresent: () => present.value,
  // queryDefaults.ts, which the real hook reaches through the hooks module, reads it when it loads.
  refetchWhenPresent: () => present.value,
  // Resolves when the signal aborts, as the real one does when nobody comes back.
  waitForPresence: (signal: AbortSignal) =>
    new Promise<void>((resolve) => {
      if (signal.aborted) resolve();
      signal.addEventListener("abort", () => resolve(), {once: true});
    }),
}));

import {useRealtime} from "./useRealtime.ts";

const scope = {filters: NO_LOG_FILTERS, q: ""};

/** A stream that stays open until its request is aborted. */
const hang = (_params: unknown, options: {signal: AbortSignal}) =>
  new Promise<"closed">((resolve) => options.signal.addEventListener("abort", () => resolve("closed"), {once: true}));

const setVisibility = (state: "visible" | "hidden") => {
  Object.defineProperty(document, "visibilityState", {value: state, configurable: true});
  document.dispatchEvent(new Event("visibilitychange"));
};

beforeEach(() => {
  run.mockReset();
  present.value = true;
  setVisibility("visible");
});
afterEach(() => {
  cleanup();
  setVisibility("visible");
});

describe("useRealtime", () => {
  // C12-r2-2: the wait for a person ended by an abort (a hidden tab) used to leave `away` set, and a stream that was open again
  // and delivering showed as Paused.
  it("does not stay Paused after the wait for a person is cut short by a hidden tab", async () => {
    present.value = false;
    run.mockResolvedValueOnce("lifetime").mockImplementation(hang);
    const {result} = renderHook(() => useRealtime({enabled: true, scope}));
    await waitFor(() => expect(result.current.isPaused).toBe(true));
    act(() => setVisibility("hidden"));
    await waitFor(() => expect(result.current.isPaused).toBe(false));
    present.value = true;
    act(() => setVisibility("visible"));
    await waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    expect(result.current.isPaused).toBe(false);
  });

  // C12-r2-4: the server cuts a stream whose cookie was rotated; the browser holds the new one, so the page opens once more before it says
  // the session is over.
  it("opens the stream once more when it ends with session, and says the session is over only after a second end", async () => {
    run.mockResolvedValueOnce("session").mockImplementation(hang);
    const {result} = renderHook(() => useRealtime({enabled: true, scope}));
    await waitFor(() => expect(run).toHaveBeenCalledTimes(2), {timeout: 3000});
    expect(result.current.status).not.toBe("session");
  });

  it("says the session is over when the second open ends with session too", async () => {
    run.mockResolvedValue("session");
    const {result} = renderHook(() => useRealtime({enabled: true, scope}));
    await waitFor(() => expect(result.current.status).toBe("session"), {timeout: 3000});
    expect(run).toHaveBeenCalledTimes(2);
  });
});
