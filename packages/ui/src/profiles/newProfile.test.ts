import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import {createLeaveClear, isPageOfProfile, leavesMadeProfile} from "./newProfile.ts";

// S1-r3-2: React StrictMode mounts, cleans up and mounts again at once; only a leave with no entering after it clears the New mark.

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("the leave that clears the New mark (S1-r3-2)", () => {
  it("does not clear on StrictMode's simulated unmount, which is followed by the effect again", () => {
    const clear = vi.fn();
    const guard = createLeaveClear(clear);
    guard.enter();
    guard.leave();
    guard.enter();
    vi.runAllTimers();
    expect(clear).not.toHaveBeenCalled();
  });

  it("clears once the screen is really left", () => {
    const clear = vi.fn();
    const guard = createLeaveClear(clear);
    guard.enter();
    guard.leave();
    vi.runAllTimers();
    expect(clear).toHaveBeenCalledTimes(1);
  });
});

describe("the pages that keep the New mark when the list is left for them (T-136)", () => {
  const ID = "0b9a4f3e-6a4e-4c3a-8d1b-2f6c7a9e1d10";

  it("keeps it for a page of the profile that was just made, in either language and on any tab", () => {
    expect(isPageOfProfile(ID, `/fa/profiles/${ID}/filters`)).toBe(true);
    expect(isPageOfProfile(ID, `/en/profiles/${ID}`)).toBe(true);
  });

  it("drops it for the list itself, another profile, another page, and when nothing was made", () => {
    expect(isPageOfProfile(ID, "/fa/profiles")).toBe(false);
    expect(isPageOfProfile(ID, "/fa/profiles/0b9a4f3e-0000-4c3a-8d1b-2f6c7a9e1d10/filters")).toBe(false);
    expect(isPageOfProfile(ID, "/fa/endpoints")).toBe(false);
    expect(isPageOfProfile(null, "/fa/profiles")).toBe(false);
  });
});

describe("the move that ends the visit of a made profile (WF2-r1-1)", () => {
  const ID = "0b9a4f3e-6a4e-4c3a-8d1b-2f6c7a9e1d10";

  it("clears when the profile's pages are left for another place than the list", () => {
    expect(leavesMadeProfile(ID, `/profiles/${ID}/filters`, "/endpoints")).toBe(true);
    expect(leavesMadeProfile(ID, `/profiles/${ID}/options`, "/profiles/0b9a4f3e-0000-4c3a-8d1b-2f6c7a9e1d10/filters")).toBe(true);
  });

  it("keeps the mark for Back to the list and for a move inside the profile", () => {
    expect(leavesMadeProfile(ID, `/profiles/${ID}/filters`, "/profiles")).toBe(false);
    expect(leavesMadeProfile(ID, `/profiles/${ID}/filters`, `/profiles/${ID}/services`)).toBe(false);
  });

  it("does not touch a mark that the person has not been on the profile's pages with (a job that ended elsewhere)", () => {
    expect(leavesMadeProfile(ID, "/endpoints", "/account")).toBe(false);
    expect(leavesMadeProfile(ID, "/profiles", "/endpoints")).toBe(false);
    expect(leavesMadeProfile(null, `/profiles/${ID}/filters`, "/endpoints")).toBe(false);
  });
});
