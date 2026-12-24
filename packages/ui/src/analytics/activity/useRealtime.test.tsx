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

  // T-405-read-4: a server that shuts down ends its streams with `unavailable`, and the next one is there a few seconds later.
  it("opens the stream again after an unavailable end, and says unavailable only when about a minute of tries have failed", async () => {
    vi.useFakeTimers();
    try {
      run.mockResolvedValue("unavailable");
      const {result} = renderHook(() => useRealtime({enabled: true, scope}));
      await act(() => vi.advanceTimersByTimeAsync(1999));
      expect(run).toHaveBeenCalledTimes(1);
      expect(result.current.status).toBe("connecting"); // Mutation: the first end is final.
      await act(() => vi.advanceTimersByTimeAsync(1));
      expect(run).toHaveBeenCalledTimes(2);
      await act(() => vi.advanceTimersByTimeAsync(4000 + 8000 + 16000 + 30000));
      expect(run).toHaveBeenCalledTimes(6);
      expect(result.current.status).toBe("unavailable"); // Mutation: the tries never end.
      await act(() => vi.advanceTimersByTimeAsync(120_000));
      expect(run).toHaveBeenCalledTimes(6);
    } finally {
      vi.useRealTimers();
    }
  });

  it("counts a refused open during a restart as one of the tries, and starts the count again when rows flow", async () => {
    vi.useFakeTimers();
    try {
      run
        .mockResolvedValueOnce("unavailable")
        .mockRejectedValueOnce(Object.assign(new Error("analytics_unavailable"), {name: "ApiError", status: 503, code: "analytics_unavailable"}))
        .mockImplementationOnce(async (_params: unknown, _options: unknown, handlers: {onTick: (id?: string) => void}) => {
          handlers.onTick("1.1");
          return "unavailable";
        })
        .mockImplementation(hang);
      const {result} = renderHook(() => useRealtime({enabled: true, scope}));
      await act(() => vi.advanceTimersByTimeAsync(2000 + 4000));
      expect(run).toHaveBeenCalledTimes(3); // Mutation: the 503 of the restarting server ends the tries.
      // The tick started the count again, so the next pause is the first one.
      await act(() => vi.advanceTimersByTimeAsync(2000));
      expect(run).toHaveBeenCalledTimes(4);
      expect(result.current.status).not.toBe("unavailable");
    } finally {
      vi.useRealTimers();
    }
  });

  // T-405-read-2: after a Clear the rows already in the page go, and the stream goes on from where it was.
  it("drops the rows on show when cleared, and keeps the position", async () => {
    let push: ((id: string) => void) | undefined;
    run.mockImplementation((params: unknown, options: {signal: AbortSignal}, handlers: {onRows: (rows: unknown[], id: string) => void}) => {
      push = (id) => handlers.onRows([{row_id: id, ts: 1}], id);
      return hang(params, options);
    });
    const {result} = renderHook(() => useRealtime({enabled: true, scope}));
    await waitFor(() => expect(push).toBeDefined());
    act(() => push!("7"));
    expect(result.current.rows).toHaveLength(1);
    act(() => result.current.clear());
    expect(result.current.rows).toHaveLength(0); // Mutation: the cleared rows stay on screen.
    act(() => result.current.pause());
    act(() => result.current.resume());
    await waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    expect(run.mock.calls[1]![1]).toMatchObject({lastEventId: "7"});
  });

  it("says the session is over when the second open ends with session too", async () => {
    run.mockResolvedValue("session");
    const {result} = renderHook(() => useRealtime({enabled: true, scope}));
    await waitFor(() => expect(result.current.status).toBe("session"), {timeout: 3000});
    expect(run).toHaveBeenCalledTimes(2);
  });
});
