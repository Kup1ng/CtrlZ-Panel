import {describe, expect, it} from "vitest";

import {REQUEST_POLL_MS, requestPollInterval} from "./catalog.ts";

// A0-r1-3. The note that follows a 202 asks for its request every 2 s. It must stop when nobody is at the page (it would hold the 15-minute admin
// session open), and when the read itself failed (it would ask for ever under an error that was never shown).

describe("requestPollInterval", () => {
  it("asks again while the request waits or runs and someone is at the page", () => {
    expect(requestPollInterval({status: "pending"}, true)).toBe(REQUEST_POLL_MS);
    expect(requestPollInterval({status: "success", data: {state: "queued"}}, true)).toBe(REQUEST_POLL_MS);
    expect(requestPollInterval({status: "success", data: {state: "running"}}, true)).toBe(REQUEST_POLL_MS);
  });

  it("stops at a final state", () => {
    expect(requestPollInterval({status: "success", data: {state: "done"}}, true)).toBe(false);
    expect(requestPollInterval({status: "success", data: {state: "failed"}}, true)).toBe(false);
  });

  it("stops with nobody at the page, so a queued request does not keep the session alive", () => {
    expect(requestPollInterval({status: "success", data: {state: "queued"}}, false)).toBe(false);
    expect(requestPollInterval({status: "pending"}, false)).toBe(false);
  });

  it("stops when the read failed and there is no row to show, but not when a row is already on screen", () => {
    expect(requestPollInterval({status: "error"}, true)).toBe(false);
    expect(requestPollInterval({status: "error", data: {state: "running"}}, true)).toBe(REQUEST_POLL_MS);
  });
});
