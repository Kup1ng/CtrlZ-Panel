import {describe, expect, it} from "vitest";

import {hasContext, replyProblem, statusMoves} from "./feedbackParts.ts";

describe("the moves of a feedback status", () => {
  it("follows 8.2", () => {
    expect(statusMoves("new")).toEqual(["read", "closed"]);
    expect(statusMoves("read")).toEqual(["closed"]);
    expect(statusMoves("replied")).toEqual(["closed"]);
    expect(statusMoves("closed")).toEqual(["read"]);
  });

  it("never offers replied, which only a reply makes", () => {
    for (const s of ["new", "read", "replied", "closed"] as const) expect(statusMoves(s)).not.toContain("replied");
  });
});

describe("the reply", () => {
  it("needs text and is held to 4000 characters", () => {
    expect(replyProblem("")).toBe("empty");
    expect(replyProblem("  \n ")).toBe("empty");
    expect(replyProblem("Thanks")).toBeNull();
    expect(replyProblem("x".repeat(4001))).toBe("too_long");
  });
});

describe("the context", () => {
  it("is there when any key holds a value", () => {
    expect(hasContext(undefined)).toBe(false);
    expect(hasContext({})).toBe(false);
    expect(hasContext({reported_domain: "example.com"})).toBe(true);
    expect(hasContext({stage: 0})).toBe(true);
  });
});
