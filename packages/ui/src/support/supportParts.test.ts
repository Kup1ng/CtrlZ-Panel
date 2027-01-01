import {describe, expect, it} from "vitest";

import {excerpt, hasReply, statusTone} from "./supportParts.ts";

describe("the support list", () => {
  it("colours a new message and an answered one, and leaves the rest plain", () => {
    expect(statusTone("new")).toBe("accent");
    expect(statusTone("replied")).toBe("success");
    expect(statusTone("read")).toBe("default");
    expect(statusTone("closed")).toBe("default");
  });

  it("knows a reply from an empty one", () => {
    expect(hasReply({admin_reply: "Thanks"})).toBe(true);
    expect(hasReply({admin_reply: ""})).toBe(false);
    expect(hasReply({})).toBe(false);
  });

  it("cuts a long message by characters and leaves a short one whole", () => {
    expect(excerpt("short")).toEqual({text: "short", cut: false});
    const long = "x".repeat(300);
    expect(excerpt(long)).toEqual({text: "x".repeat(280), cut: true});
    expect(excerpt("😀".repeat(10), 4)).toEqual({text: "😀😀😀😀", cut: true});
  });
});
