"use client";

import {isUserPresent, waitForPresence} from "@ctrlz/api-client/activity.ts";
import {hasCode, isApiError} from "@ctrlz/api-client/errors.ts";
import {runLogStream, type LogStreamParams} from "@ctrlz/api-client/analyticsStream.ts";
import {logStreamParams, type AnalyticsLogRow, type LogScope} from "@ctrlz/api-client/hooks/analyticsLogs.ts";
import {useCallback, useEffect, useReducer, useRef, useState, useSyncExternalStore} from "react";

import {mergeLive, REALTIME_KEEP} from "./logModel.ts";

// Real-Time of the Activity Log (spec p5-analytics 8.3, 8.7): the rows of one stream, newest at the top, at most 500 kept. The hook owns
// the connection and nothing else.
//
//  - A stream ends by itself at 30 minutes (`lifetime`) and a proxy may cut one: the hook opens it again from the last position it saw
//    (`Last-Event-ID`), so no row is skipped and none is shown twice (`mergeLive` also drops a repeated one).
//  - A tick carries the position too, so a stream that matched nothing for a while still resumes from where it was (Pause, a hidden tab, the
//    30 minute end), and the rows that came in meanwhile are not skipped.
//  - The stream that opens again by itself waits for a person (spec 8.5, AUTH 3.3): a tab nobody touches would otherwise open a request
//    every 30 minutes for as long as the screen is on. The stream does not slide the session on the server either (C12-r1-6); this is the
//    half that keeps a page from asking at all. It shows Paused and goes on at the first input.
//  - Pause closes the stream and Resume opens it from the same position. A hidden tab closes it too and opens it again when the tab is back,
//    so an unattended tab holds none of the tenant's Real-Time places.
//  - A full quota (409 `realtime_limit`) is a state of its own and the page says the number. An ended session, a stopped analytics store and
//    any other failure are states with a way to try again, never a silent stop.
//  - A stream that ends with `unavailable` is what a server that is shutting down sends (an upgrade, a restart). The page waits and opens
//    it again, a few times over about a minute, before it says analytics is unavailable.
//  - A Clear empties the list: the server hides those rows from then on, and the ones already here must go too.
//
// The state is keyed by the filters and the search text: another key is another list, and the rows of the old one are not shown for it.

export type RealtimeStatus = "connecting" | "live" | "paused" | "limit" | "session" | "unavailable" | "error";

type State = {key: string; status: RealtimeStatus; rows: AnalyticsLogRow[]; error: unknown};
type Action =
  | {type: "status"; key: string; status: RealtimeStatus; error?: unknown}
  | {type: "rows"; key: string; rows: AnalyticsLogRow[]}
  | {type: "clear"; key: string};

const fresh = (key: string): State => ({key, status: "connecting", rows: [], error: undefined});

function reduce(state: State, action: Action): State {
  // An answer that belongs to another list (the filters changed while it was on its way) is dropped.
  const base = state.key === action.key ? state : fresh(action.key);
  if (action.type === "rows") return {...base, status: "live", rows: mergeLive(base.rows, action.rows, REALTIME_KEEP)};
  if (action.type === "clear") return {...base, rows: []};
  return {...base, status: action.status, error: action.error};
}

const subscribeVisibility = (listener: () => void) => {
  document.addEventListener("visibilitychange", listener);
  return () => document.removeEventListener("visibilitychange", listener);
};
const isVisible = () => document.visibilityState !== "hidden";

const wait = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      resolve();
    });
  });

/** Failures of the network that are worth trying again, with a pause that grows. After this many the page says so and offers a button. */
const NETWORK_TRIES = 3;

/** The pauses before the tries after an `unavailable` end: about a minute in all, which spans a restart of the panel. */
const DRAIN_WAITS_MS = [2000, 4000, 8000, 16000, 30000] as const;

/** What a server that is away for a moment answers, itself or through the proxy in front of it. */
const isAway = (error: unknown) => !isApiError(error) || error.status === 502 || error.status === 503 || error.status === 504;

export function useRealtime(options: {enabled: boolean; scope: Pick<LogScope, "filters" | "q">}) {
  const {enabled, scope} = options;
  const key = JSON.stringify(logStreamParams(scope));
  const [paused, setPaused] = useState(false);
  const [attempt, setAttempt] = useState(0);
  // The stream is waiting for a person to be back before it opens again.
  const [away, setAway] = useState(false);
  const visible = useSyncExternalStore(subscribeVisibility, isVisible, () => true);
  const [state, dispatch] = useReducer(reduce, key, fresh);
  // The position after the last block of the list that is on show, to resume from. It is of one key only.
  const position = useRef<{key: string; id: string} | null>(null);

  const active = enabled && !paused && visible;

  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    const {signal} = controller;
    // The key is the parameters, so the effect needs nothing else of them (a ref written in render would be read by the loop).
    const streamParams = JSON.parse(key) as LogStreamParams;
    void (async () => {
      let failures = 0;
      // A stream that ended with `session` is opened once more before the page says the session is over: a password change, a phone
      // change or a reauth of the person in another tab rotates the cookie, the server cuts the stream held by the old one, and the
      // browser already carries the new one. A session that is really gone answers session_expired to that second open (C12-r2-4).
      let reopenedForSession = false;
      // How many of the tries after an `unavailable` end have been taken; a stream that delivers starts the count again.
      let drained = 0;
      const alive = () => {
        failures = 0;
        drained = 0;
        reopenedForSession = false;
      };
      // A stream opens again by itself only while a person is at the page.
      const forPerson = async () => {
        if (isUserPresent()) return;
        setAway(true);
        await waitForPresence(signal);
        if (!signal.aborted) setAway(false);
      };
      const drainPause = async () => {
        dispatch({type: "status", key, status: "connecting"});
        await wait(DRAIN_WAITS_MS[drained++]!, signal);
        if (!signal.aborted) await forPerson();
      };
      while (!signal.aborted) {
        try {
          const lastEventId = position.current?.key === key ? position.current.id : undefined;
          const ended = await runLogStream(
            streamParams,
            {lastEventId, signal},
            {
              onRows: (rows, id) => {
                alive();
                if (id) position.current = {key, id};
                dispatch({type: "rows", key, rows});
              },
              onTick: (id) => {
                alive();
                if (id) position.current = {key, id};
                dispatch({type: "status", key, status: "live"});
              },
            },
          );
          if (signal.aborted) return;
          if (ended === "session" && !reopenedForSession) {
            reopenedForSession = true;
            await wait(500, signal);
            continue;
          }
          if (ended === "unavailable" && drained < DRAIN_WAITS_MS.length) {
            await drainPause();
            continue;
          }
          if (ended === "session" || ended === "unavailable") {
            dispatch({type: "status", key, status: ended});
            return;
          }
          // `lifetime` (30 minutes) or a body that ended with no word: open it again from where it stopped, once a person is at the page.
          await forPerson();
          if (signal.aborted) return;
          await wait(500, signal);
        } catch (error) {
          if (signal.aborted) return;
          if (hasCode(error, "realtime_limit")) return dispatch({type: "status", key, status: "limit", error});
          if (hasCode(error, "session_expired")) return dispatch({type: "status", key, status: "session", error});
          // Inside the tries of a restart, a server that is still away costs one of them.
          if (drained > 0 && drained < DRAIN_WAITS_MS.length && isAway(error)) {
            await drainPause();
            continue;
          }
          if (hasCode(error, "analytics_unavailable")) return dispatch({type: "status", key, status: "unavailable", error});
          const network = !isApiError(error) || error.status === 503;
          failures += 1;
          if (!network || failures >= NETWORK_TRIES) return dispatch({type: "status", key, status: "error", error});
          dispatch({type: "status", key, status: "connecting"});
          await wait(2000 * failures, signal);
        }
      }
    })();
    return () => {
      controller.abort();
      // `away` is only true while the loop of this effect waits for a person. An abort during that wait (a hidden tab, Pause, other
      // filters) leaves the wait without reaching the setAway(false) below it, and a stale true would show a stream that is open and
      // delivering as Paused (C12-r2-2).
      setAway(false);
    };
  }, [active, key, attempt]);

  const view = state.key === key ? state : fresh(key);
  const status: RealtimeStatus = !enabled ? "connecting" : paused || away ? "paused" : view.status;
  return {
    status,
    rows: view.rows,
    error: view.error,
    isPaused: paused || away,
    /** Drops the rows on show, after a Clear. The position stays, so the stream goes on with what comes next. */
    clear: useCallback(() => dispatch({type: "clear", key}), [key]),
    pause: useCallback(() => setPaused(true), []),
    resume: useCallback(() => setPaused(false), []),
    /** Tries again after a stop that is not the person's (an error, an ended session, a full quota). */
    retry: useCallback(() => {
      // The position is kept, so the retry resumes where the list stopped.
      dispatch({type: "status", key, status: "connecting"});
      setPaused(false);
      setAttempt((n) => n + 1);
    }, [key]),
  };
}
