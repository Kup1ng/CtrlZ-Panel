import {afterEach, describe, expect, it, vi} from "vitest";

// W-r1-6, W-r1-11: the keys of the removed reminder hold a sign-in's IPv4 address and must go, at load and at every end of a session.
function storage(initial: Record<string, string>) {
  const map = new Map(Object.entries(initial));
  return {
    map,
    get length() {
      return map.size;
    },
    key: (i: number) => [...map.keys()][i] ?? null,
    removeItem: (k: string) => void map.delete(k),
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => void map.set(k, v),
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("forgetOldReminder", () => {
  it("removes the old keys when it loads and keeps every other key", async () => {
    const local = storage({"ctrlz.freeDnsRemind.ep-1": "203.0.113.7", "ctrlz.freeDnsRemind.ep-2": "198.51.100.9", "ctrlz.haptics": "1"});
    vi.stubGlobal("window", {localStorage: local});
    await import("./forgetOldReminder.ts");
    expect([...local.map.keys()]).toEqual(["ctrlz.haptics"]);
  });

  it("removes a key that was written after the load when a session ends", async () => {
    const local = storage({});
    vi.stubGlobal("window", {localStorage: local});
    // Both modules come from the graph the reset just made, so the handler under test is the one the load-time call registered, not one left by an earlier test.
    const {runSessionEnd} = await import("@ctrlz/api-client/sessionEnd.ts");
    await import("./forgetOldReminder.ts");
    local.map.set("ctrlz.freeDnsRemind.ep-3", "192.0.2.1");
    runSessionEnd();
    expect(local.map.size).toBe(0);
  });

  it("does not throw when storage is refused", async () => {
    vi.stubGlobal("window", {
      get localStorage(): never {
        throw new Error("denied");
      },
    });
    await expect(import("./forgetOldReminder.ts")).resolves.toBeDefined();
  });
});
