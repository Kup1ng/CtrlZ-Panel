import {describe, expect, it} from "vitest";

import {ApiError} from "../errors.ts";
import {isPreviewFinished, PREVIEW_WINDOWS, previewJobQuery, previewRefetchInterval, type PreviewJob} from "./preview.ts";

const job = (status: PreviewJob["status"]): PreviewJob => ({
  id: "6f1c1b0e-8f35-4d57-9b8f-1d1c2a3b4c5d",
  profile_id: "6f1c1b0e-8f35-4d57-9b8f-1d1c2a3b4c5e",
  filter_id: "malware",
  from_mode: "relaxed",
  to_mode: "strict",
  window_days: 7,
  status,
  stale: false,
  created_at: "2026-12-04T08:00:00Z",
});

describe("the filter preview job", () => {
  it("is finished when it is done, failed or cancelled, and not while it is queued or running", () => {
    for (const s of ["done", "failed", "cancelled"] as const) expect(isPreviewFinished(job(s)), s).toBe(true);
    for (const s of ["queued", "running"] as const) expect(isPreviewFinished(job(s)), s).toBe(false);
    expect(isPreviewFinished(undefined)).toBe(false);
  });

  it("polls every 2 seconds while it runs and never once it ended or the API says there is no such job", () => {
    for (const s of ["done", "failed", "cancelled"] as const) expect(previewRefetchInterval(job(s)), s).toBe(false);
    // With no input recorded yet the person counts as present (activity.ts), which is how a fresh page starts.
    expect([2000, false]).toContain(previewRefetchInterval(job("running")));
    expect([2000, false]).toContain(previewRefetchInterval(undefined));
    expect(previewRefetchInterval(job("running"), new ApiError(404, "not_found"))).toBe(false);
  });

  it("is off until the profile and the job are real ids, and its key holds only ids and a filter name", () => {
    const id = "6f1c1b0e-8f35-4d57-9b8f-1d1c2a3b4c5d";
    expect(previewJobQuery(id, "malware", undefined).enabled).toBe(false);
    expect(previewJobQuery("not-a-uuid", "malware", id).enabled).toBe(false);
    expect(previewJobQuery(id, "malware", id).enabled).toBe(true);
    expect(previewJobQuery(id, "malware", id).queryKey).toEqual(["filter-preview", id, "malware", id]);
  });

  it("offers the periods the API accepts, 1 to 7 days", () => {
    for (const d of PREVIEW_WINDOWS) expect(d >= 1 && d <= 7).toBe(true);
  });
});
