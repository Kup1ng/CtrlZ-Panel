import {afterEach, describe, expect, it, vi} from "vitest";

import {createApiClient} from "./core.ts";
import type {paths} from "./generated/panel";
import {resetServerClock, serverNow} from "./serverClock.ts";

const BROWSER_NOW = Date.parse("2026-12-23T10:00:00Z");

afterEach(() => {
  vi.useRealTimers();
  resetServerClock();
});

/** One answer of the tenant API with the status and `Date` given (none when it is undefined). */
async function answer(status: number, date: string | undefined): Promise<void> {
  const fetch = async () =>
    new Response(JSON.stringify({items: []}), {status, headers: {"content-type": "application/json", ...(date ? {Date: date} : {})}});
  const api = createApiClient<paths>({baseUrl: "http://panel.test/api/v1", fetch, refresh: false});
  await api.GET("/profiles").catch(() => undefined);
}

describe("serverNow", () => {
  // Fails if the client does not keep the Date of its answers, or keeps it only of the ones that succeed.
  it.each([200, 409])("follows the Date of a %i answer", async (status) => {
    vi.useFakeTimers({now: BROWSER_NOW});
    expect(serverNow()).toBe(BROWSER_NOW);
    await answer(status, new Date(BROWSER_NOW - 600_000).toUTCString());
    expect(serverNow()).toBe(BROWSER_NOW - 600_000);
  });

  // Fails if an answer with no readable Date resets the offset to the device's clock.
  it("keeps what it knows through an answer that says nothing", async () => {
    vi.useFakeTimers({now: BROWSER_NOW});
    await answer(200, new Date(BROWSER_NOW + 90_000).toUTCString());
    await answer(200, undefined);
    await answer(200, "tomorrow-ish");
    expect(serverNow()).toBe(BROWSER_NOW + 90_000);
  });
});
