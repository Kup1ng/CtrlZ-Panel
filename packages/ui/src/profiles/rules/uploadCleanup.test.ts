import {ApiError} from "@ctrlz/api-client/errors.ts";
import {describe, expect, it} from "vitest";

import {folderToRemove, madeFolderIsEmpty, uploadFailed, uploadFilled, uploadSent, uploadWasRefused, type UploadProgress} from "./uploadCleanup.ts";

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

describe("an upload in flight (PF-r2-1)", () => {
  const fresh = (): UploadProgress => ({made: "f1", filled: false, ambiguous: false});

  it("keeps the folder while the request has not been answered, so an unmount cannot delete what it is filling", () => {
    const p = fresh();
    uploadSent(p);
    expect(folderToRemove(p)).toBeNull();
  });

  it("gives the folder back for removal after a refusal, and keeps it after an error that may have come after the write", () => {
    const refused = fresh();
    uploadFailed(refused, uploadSent(refused), new ApiError(422, "validation_failed"));
    expect(folderToRemove(refused)).toBe("f1");

    const lost = fresh();
    uploadFailed(lost, uploadSent(lost), new TypeError("Failed to fetch"));
    expect(folderToRemove(lost)).toBeNull();
    const server = fresh();
    uploadFailed(server, uploadSent(server), new ApiError(503, "internal"));
    expect(folderToRemove(server)).toBeNull();
  });

  it("keeps an earlier doubt when a later attempt is refused (job_running for the job the lost attempt started)", () => {
    const p = fresh();
    uploadFailed(p, uploadSent(p), new TypeError("Failed to fetch"));
    uploadFailed(p, uploadSent(p), new ApiError(409, "job_running"));
    expect(folderToRemove(p)).toBeNull();
  });

  it("never removes a folder that got its rules", () => {
    const p = fresh();
    uploadSent(p);
    uploadFilled(p);
    expect(folderToRemove(p)).toBeNull();
  });
});

describe("madeFolderIsEmpty", () => {
  // Fails if the folder of a failed job goes without a look at it: rules the person added while the job ran would go with it.
  it("lets go only a folder that is there and holds no rule", () => {
    expect(madeFolderIsEmpty([{id: "f1", rule_count: 0}], "f1")).toBe(true);
    expect(madeFolderIsEmpty([{id: "f1", rule_count: 2}], "f1")).toBe(false);
    expect(madeFolderIsEmpty([{id: "f2", rule_count: 0}], "f1")).toBe(false);
  });
});
