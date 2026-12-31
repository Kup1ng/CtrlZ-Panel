import {describe, expect, it} from "vitest";

import {analyticsLevel} from "./statusParts.ts";

// P5 8.9: the Status page's analytics row.

describe("analyticsLevel (P5 8.9)", () => {
  it("maps the three states of GET /analytics/status to the page's levels", () => {
    expect(analyticsLevel("ok")).toBe("ok");
    expect(analyticsLevel("delayed")).toBe("degraded");
    expect(analyticsLevel("unavailable")).toBe("down");
  });

  it("reads a state it does not know, or none, as not reported and never as healthy", () => {
    expect(analyticsLevel(undefined)).toBe("unknown");
    expect(analyticsLevel("stopped")).toBe("unknown");
    expect(analyticsLevel("")).toBe("unknown");
    expect(analyticsLevel("OK")).toBe("unknown");
  });
});
