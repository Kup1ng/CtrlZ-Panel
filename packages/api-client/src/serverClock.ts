// The server's time, as far as this browser can know it. A time the API hands out as "on until then" or "expired at" was stamped on the
// server's clock, and the device's own is the one clock nobody keeps: ten minutes ahead of it, a five minute Disable reads as over while
// the node is still not filtering. Every answer of this origin carries `Date`, so the difference is kept from the latest one.

let offsetMs = 0;

/**
 * How far the server is ahead of this browser, in ms (negative: behind), or undefined when the answer has no usable `Date`. The browser
 * time is the middle of `sentAt` and `receivedAt`, because the header was written somewhere between the two. A header that is not a date
 * says nothing rather than something wrong.
 */
export function serverClockOffset(dateHeader: string | null | undefined, sentAt: number, receivedAt: number): number | undefined {
  if (!dateHeader) return undefined;
  const server = Date.parse(dateHeader);
  if (!Number.isFinite(server)) return undefined;
  return server - (sentAt + receivedAt) / 2;
}

/**
 * Keeps the offset of an answer that has just arrived. The arrival stands for both ends of the request: the API writes `Date` with the
 * response, so a slow upload or a long job would put the middle far from the moment the header was written. What is left of the error is
 * the one-second resolution of the header and the way down, both of which make a pause end a moment late and never early.
 */
export function noteServerDate(dateHeader: string | null | undefined, receivedAt: number = Date.now()): void {
  offsetMs = serverClockOffset(dateHeader, receivedAt, receivedAt) ?? offsetMs;
}

/** `Date.now()` on the server's clock; the browser's own until an answer with a `Date` has arrived. */
export function serverNow(): number {
  return Date.now() + offsetMs;
}

/** For tests: forgets the offset. */
export function resetServerClock(): void {
  offsetMs = 0;
}
