import {ApiError} from "@ctrlz/api-client/errors.ts";
import {describe, expect, it} from "vitest";

import {folderToRemove, uploadWasRefused} from "./uploadCleanup.ts";

describe("uploadWasRefused (PF-r1-2)", () => {
  it("is true for a 4xx answer, job_running and validation_failed included", () => {
    expect(uploadWasRefused(new ApiError(422, "validation_failed"))).toBe(true);
    expect(uploadWasRefused(new ApiError(409, "job_running"))).toBe(true);
  });

  it("is false when the server may have written the rules: a 5xx or an error with no answer", () => {
    expect(uploadWasRefused(new ApiError(500, "internal"))).toBe(false);
    expect(uploadWasRefused(new ApiError(503, "internal"))).toBe(false);
    expect(uploadWasRefused(new TypeError("Failed to fetch"))).toBe(false);
    expect(uploadWasRefused(null)).toBe(false);
  });
});

describe("folderToRemove", () => {
  it("names the folder only when it was made, got nothing and the last failure was not ambiguous", () => {
    expect(folderToRemove({made: "f1", filled: false, ambiguous: false})).toBe("f1");
    expect(folderToRemove({made: "f1", filled: true, ambiguous: false})).toBeNull();
    expect(folderToRemove({made: "f1", filled: false, ambiguous: true})).toBeNull();
    expect(folderToRemove({made: null, filled: false, ambiguous: false})).toBeNull();
  });
});
