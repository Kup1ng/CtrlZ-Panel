import {describe, expect, it} from "vitest";

import {behind, nodeTone, stepsDone, upgradeTone} from "./upgradeParts.ts";

describe("the upgrade state", () => {
  it("is calm when up to date, amber while staged or running, red when stopped or closed", () => {
    expect(upgradeTone("up_to_date")).toBe("success");
    expect(upgradeTone("staged")).toBe("warning");
    expect(upgradeTone("running")).toBe("warning");
    expect(upgradeTone("stopped_at_node")).toBe("danger");
    expect(upgradeTone("failed_rolled_back")).toBe("danger");
    expect(upgradeTone("rollback_closed")).toBe("danger");
  });

  it("reads each node state", () => {
    expect(nodeTone("ok")).toBe("success");
    expect(nodeTone("requested")).toBe("warning");
    expect(nodeTone("idle")).toBe("default");
    expect(["rolled_back", "failed", "refused"].map((s) => nodeTone(s as never))).toEqual(["danger", "danger", "danger"]);
  });

  it("marks a node on another version and counts the steps that finished", () => {
    expect(behind({version: "2026.11.9"}, "2026.12.1")).toBe(true);
    expect(behind({version: "2026.12.1"}, "2026.12.1")).toBe(false);
    expect(stepsDone([{state: "ok"}, {state: "running"}, {state: "pending"}, {state: "failed"}])).toEqual({done: 1, total: 4});
  });
});
