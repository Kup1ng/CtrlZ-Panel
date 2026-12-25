import {useEffect, useRef, useState} from "react";

export const SLOW_MS = 3_000;
export const GIVE_UP_MS = 12_000;

/**
 * The two clocks of one Domain Test run: after 3 s the page says "taking longer than usual", and at 12 s it stops waiting (the API ends a
 * test by 10 s on its own, so this is a stop for a server that does not answer).
 *
 * Giving up is never decided from the clock alone. A test that ended before the 12 s (its answer is on the page, and a dialog may be open
 * on it) is left as it is, and a test the page has not seen end is read once more before the page says it stopped: polling pauses while
 * the tab is hidden or nobody is at the page, so a test that finished meanwhile would otherwise be reported as lost.
 *
 * `readOnce` asks the server again and answers whether the test has ended. `onGiveUp` is called at most once per run, only when it has not.
 */
export function useRunClock(
  runId: string | undefined,
  ended: boolean,
  readOnce: () => Promise<boolean>,
  onGiveUp: (runId: string) => void,
): {slow: boolean} {
  const [slowFor, setSlowFor] = useState<string | undefined>(undefined);
  // The latest values for the timers, which are set once per run and must not restart when a render brings new ones.
  const latest = useRef({ended, readOnce, onGiveUp});
  useEffect(() => {
    latest.current = {ended, readOnce, onGiveUp};
  });

  useEffect(() => {
    if (!runId) return;
    let live = true;
    const slow = setTimeout(() => setSlowFor(runId), SLOW_MS);
    const giveUp = setTimeout(() => {
      if (latest.current.ended) return;
      void (async () => {
        let over = false;
        try {
          over = await latest.current.readOnce();
        } catch {
          // No answer to the last read is the same as a test that has not ended.
        }
        if (live && !over) latest.current.onGiveUp(runId);
      })();
    }, GIVE_UP_MS);
    return () => {
      live = false;
      clearTimeout(slow);
      clearTimeout(giveUp);
    };
  }, [runId]);

  return {slow: runId !== undefined && slowFor === runId};
}
