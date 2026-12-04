import {afterEach, describe, expect, it, vi} from "vitest";

import {DIALOG_PARAMS, pushedKey, urlWith} from "./useUrlDialog.ts";

describe("urlWith", () => {
  it("sets the parameter and keeps the others, the path and the fragment", () => {
    expect(urlWith("https://x.test/fa/profiles?a=1#top", "ruleDialog", "42")).toBe("/fa/profiles?a=1&ruleDialog=42#top");
  });

  it("replaces an existing value and removes on null", () => {
    expect(urlWith("https://x.test/fa/p?helpPane=a&b=2", "helpPane", "c")).toBe("/fa/p?helpPane=c&b=2");
    expect(urlWith("https://x.test/fa/p?helpPane=a&b=2", "helpPane", null)).toBe("/fa/p?b=2");
    expect(urlWith("https://x.test/fa/p?helpPane=a", "helpPane", null)).toBe("/fa/p");
  });

  it("escapes a value instead of letting it add a parameter", () => {
    expect(urlWith("https://x.test/p", "step", "1&evil=1")).toBe("/p?step=1%26evil%3D1");
  });
});

describe("DIALOG_PARAMS", () => {
  it("holds the ten parameters of the wireframe notes (T-117), then the shell, the admin ones and the filter preview's (P5 9.2)", () => {
    expect([...DIALOG_PARAMS]).toEqual([
      "profileDialog",
      "serviceDialog",
      "ruleDialog",
      "deviceDialog",
      "endpointGroupDialog",
      "ipDialog",
      "deviceId",
      "helpPane",
      "setupOs",
      "step",
      "notificationsDialog",
      "dialog",
      "enrollmentId",
      "pairId",
      "configId",
      "filterDialog",
    ]);
  });

  it("has no parameter that could carry a secret (R21)", () => {
    for (const p of DIALOG_PARAMS) expect(p).not.toMatch(/ticket|secret|code|password|token|otp|recovery/i);
  });

  it("keeps one storage key per parameter", () => {
    expect(new Set(DIALOG_PARAMS.map(pushedKey)).size).toBe(DIALOG_PARAMS.length);
  });
});

// The hook's own logic (wp7-r1-5): it was covered only through the browser. A small stand-in for the
// browser's history, storage and the page's search parameters is enough, because the hook reads nothing else.
describe("useUrlDialog", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
    vi.doUnmock("next/navigation");
  });

  async function setup(startUrl: string) {
    vi.resetModules();
    const store = new Map<string, string>();
    const listeners = new Map<string, Array<() => void>>();
    const win = {
      location: {href: startUrl},
      history: {
        pushState: vi.fn((_s: unknown, _t: string, url: string) => void (win.location.href = new URL(url, win.location.href).href)),
        replaceState: vi.fn((_s: unknown, _t: string, url: string) => void (win.location.href = new URL(url, win.location.href).href)),
        back: vi.fn(),
      },
      addEventListener: (name: string, fn: () => void) => void listeners.set(name, [...(listeners.get(name) ?? []), fn]),
      removeEventListener: (name: string, fn: () => void) => void listeners.set(name, (listeners.get(name) ?? []).filter((f) => f !== fn)),
    };
    // The browser calls every listener of an event, in the order they were added.
    const fire = (name: string) => [...(listeners.get(name) ?? [])].forEach((fn) => fn());
    vi.stubGlobal("window", win);
    vi.stubGlobal("sessionStorage", {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    });
    vi.doMock("next/navigation", () => ({useSearchParams: () => new URL(win.location.href).searchParams}));
    const {renderToString} = await import("react-dom/server");
    const {createElement} = await import("react");
    const mod = await import("./useUrlDialog.ts");
    let dialog!: ReturnType<typeof mod.useUrlDialog>;
    const read = () => {
      renderToString(
        createElement(() => {
          dialog = mod.useUrlDialog("ruleDialog");
          return null;
        }),
      );
      return dialog;
    };
    return {win, store, listeners, fire, read, mod};
  }

  it("pushes one entry to open, and Back is what closes a dialog this tab opened", async () => {
    const {win, store, read, mod} = await setup("https://x.test/fa/p?a=1");
    read().open("tall");
    expect(win.history.pushState).toHaveBeenCalledOnce();
    expect(win.location.href).toBe("https://x.test/fa/p?a=1&ruleDialog=tall");
    expect(store.get(mod.pushedKey("ruleDialog"))).toBe("1");
    expect(read().isOpen).toBe(true);
    read().close();
    expect(win.history.back).toHaveBeenCalledOnce();
    expect(win.history.replaceState).not.toHaveBeenCalled();
    expect(store.has(mod.pushedKey("ruleDialog"))).toBe(false);
  });

  it("changes the value of an open dialog in place, with no new entry", async () => {
    const {win, read} = await setup("https://x.test/fa/p?ruleDialog=first");
    read().open("second");
    expect(win.history.pushState).not.toHaveBeenCalled();
    expect(win.history.replaceState).toHaveBeenCalledOnce();
    expect(win.location.href).toBe("https://x.test/fa/p?ruleDialog=second");
  });

  it("strips the parameter instead of calling back() when the visitor arrived on the link", async () => {
    const {win, read} = await setup("https://x.test/fa/p?ruleDialog=tall&a=1#x");
    expect(read().value).toBe("tall");
    read().close();
    expect(win.history.back).not.toHaveBeenCalled();
    expect(win.location.href).toBe("https://x.test/fa/p?a=1#x");
  });

  it("treats an empty value as closed", async () => {
    const {read} = await setup("https://x.test/fa/p?ruleDialog=");
    expect(read().isOpen).toBe(false);
    expect(read().value).toBeNull();
  });

  it("forgets the pushed flag when the history moved past the entry, so a later close cannot leave the app", async () => {
    const {win, store, fire, read, mod} = await setup("https://x.test/fa/p");
    read().open("tall");
    expect(store.get(mod.pushedKey("ruleDialog"))).toBe("1");
    win.location.href = "https://x.test/fa/p"; // Back: the parameter is gone
    fire("popstate");
    expect(store.has(mod.pushedKey("ruleDialog"))).toBe(false);
  });

  it("keeps the flag of a dialog that is still in the URL on popstate", async () => {
    const {win, store, fire, read, mod} = await setup("https://x.test/fa/p");
    read().open("tall");
    fire("popstate");
    expect(win.location.href).toContain("ruleDialog=tall");
    expect(store.get(mod.pushedKey("ruleDialog"))).toBe("1");
  });

  // PF-r1-5: opening a page from a dialog (Add, Import, Duplicate) must not leave the list twice in the history.
  describe("leaveDialogEntry", () => {
    afterEach(() => vi.useRealTimers());

    it("drops the entry this tab pushed with one Back, and goes on only after the history has moved", async () => {
      vi.useFakeTimers();
      const {win, store, fire, read, mod} = await setup("https://x.test/fa/profiles");
      read().open("add");
      const then = vi.fn();
      mod.leaveDialogEntry("ruleDialog", then);
      expect(win.history.back).toHaveBeenCalledOnce();
      expect(win.history.replaceState).not.toHaveBeenCalled();
      expect(store.has(mod.pushedKey("ruleDialog"))).toBe(false);
      expect(then).not.toHaveBeenCalled();
      win.location.href = "https://x.test/fa/profiles"; // Back landed on the list
      fire("popstate");
      vi.advanceTimersByTime(1);
      expect(then).toHaveBeenCalledOnce();
      vi.advanceTimersByTime(1000); // the fallback timer is gone: it does not run it again
      expect(then).toHaveBeenCalledOnce();
    });

    it("goes on after a short wait when no popstate comes", async () => {
      vi.useFakeTimers();
      const {win, read, mod} = await setup("https://x.test/fa/profiles");
      read().open("add");
      const then = vi.fn();
      mod.leaveDialogEntry("ruleDialog", then);
      vi.advanceTimersByTime(700);
      expect(then).toHaveBeenCalledOnce();
      expect(win.history.back).toHaveBeenCalledOnce();
    });

    it("strips the parameter and goes on at once when the visitor arrived on the link", async () => {
      const {win, mod} = await setup("https://x.test/fa/profiles?ruleDialog=add");
      const then = vi.fn();
      mod.leaveDialogEntry("ruleDialog", then);
      expect(win.history.back).not.toHaveBeenCalled();
      expect(win.location.href).toBe("https://x.test/fa/profiles");
      expect(then).toHaveBeenCalledOnce();
    });
  });
});
