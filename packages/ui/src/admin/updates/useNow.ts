"use client";

import {useEffect, useState} from "react";

// The current time for a page that colours things by how much time is left (a grant, a certificate, a bundle's expiry). Read once when the page
// mounts, because a render must not read the clock, and again every minute so a card that crosses a threshold while the tab is open changes.
export function useNow(everyMs = 60_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), everyMs);
    return () => clearInterval(timer);
  }, [everyMs]);
  return now;
}
