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

  it("marks a node below its own target and counts the steps that finished", () => {
    expect(behind({version: "41", target: "42"})).toBe(true);
    expect(behind({version: "42", target: "42"})).toBe(false);
    expect(behind({version: "43", target: "42"})).toBe(false);
    // No target asked: the node is not behind, whatever its number is next to the name of a panel release.
    expect(behind({version: "41"})).toBe(false);
    expect(behind({version: "", target: "42"})).toBe(true);
    expect(behind({version: "x", target: "42"})).toBe(false);
    expect(stepsDone([{state: "ok"}, {state: "running"}, {state: "pending"}, {state: "failed"}])).toEqual({done: 1, total: 4});
  });
});
