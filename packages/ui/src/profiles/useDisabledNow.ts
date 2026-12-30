"use client";

import {serverNow} from "@ctrlz/api-client/serverClock.ts";
import {useEffect, useState} from "react";

import {isDisabledNow} from "./options/optionModel.ts";

// Whether a profile is paused right now (T-138, T-401-screens-1). The API leaves `disabled_until` out once it has passed, but a list that
// is already on screen still holds the value it read, and a pause ends by the clock with no write and so no refetch. Every place that
// says "disabled" asks this, and a timer takes the word away at the moment the pause ends.
// The end was stamped by the server, so it is judged on the server's time and not on the device's (serverClock.ts).

/** A timer cannot wait more than about 24.8 days, so a longer pause is waited out in parts (S2-r3-4). */
const LONGEST_TIMER_MS = 2_147_000_000;

export function useDisabledNow(disabledUntil: string | undefined): boolean {
  const [now, setNow] = useState(() => serverNow());
  const on = isDisabledNow(disabledUntil, now);
  // Armed for as long as `now` says "on", also when the end has passed meanwhile: `now` may be older than the value that just arrived,
  // and then only this timer brings it up to date.
  useEffect(() => {
    if (!on || !disabledUntil) return;
    const wait = Math.max(0, Date.parse(disabledUntil) - serverNow()) + 250;
    const timer = window.setTimeout(() => setNow(serverNow()), Math.min(wait, LONGEST_TIMER_MS));
    return () => window.clearTimeout(timer);
  }, [disabledUntil, on, now]);
  return on;
}
