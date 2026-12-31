import {runSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";
import {afterEach, describe, expect, it} from "vitest";

import {noteRefusedPreviewWindow, refusedPreviewWindow} from "./refusedWindow.ts";

// C5-r2-3: what one opening of the dialog learned from a 422 is known to the next, so a tenant with a short retention does not spend the day's
// preview starts on the same refusal at every opening.

afterEach(() => {
  runSessionEnd();
});

describe("the refused preview period", () => {
  it("is unknown until the API refuses one", () => {
    expect(refusedPreviewWindow()).toBeNull();
  });

  it("keeps the shortest refusal, whatever order they come in", () => {
    noteRefusedPreviewWindow(7);
    noteRefusedPreviewWindow(3);
    noteRefusedPreviewWindow(7);
    expect(refusedPreviewWindow()).toBe(3);
  });

  it("is dropped with the session, so the next tenant starts at the longest period", () => {
    noteRefusedPreviewWindow(3);
    runSessionEnd();
    expect(refusedPreviewWindow()).toBeNull();
  });
});
