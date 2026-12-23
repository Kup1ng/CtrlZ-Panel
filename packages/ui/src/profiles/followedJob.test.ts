import {runSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";
import {afterEach, describe, expect, it} from "vitest";

import {closeJobDialog, followJob, peekFollowedJob, peekFollowedJobs, resolveFollowedJob, stopFollowingJob, takeJobOutcome} from "./followedJob.ts";
import {markNewProfile, peekNewProfile} from "./newProfile.ts";

// S1-r2-1, S1-r2-4 and T-401-screens-3: the store of the followed jobs belongs to one session, its dialog to one page, and the end of a
// job is announced once. (What the follower does with an entry is the e2e of profiles.jobs.spec.ts and profiles.gate.spec.ts.)

afterEach(() => {
  runSessionEnd();
});

const rules = (jobId: string) => ({jobId, kind: "rules_batch" as const, action: {do: "delete" as const}});

describe("the followed job (S1-r2-1)", () => {
  // Fails if closing the dialog drops the entry: nothing would follow the job any more.
  it("keeps following after its dialog is closed, with the page the dialog was opened on", () => {
    followJob({jobId: "job-1", kind: "import"}, "/profiles");
    expect(peekFollowedJob()).toMatchObject({open: true, path: "/profiles", jobId: "job-1", kind: "import", resumed: false});
    closeJobDialog();
    expect(peekFollowedJob()).toMatchObject({open: false, path: "/profiles", jobId: "job-1", kind: "import"});
  });

  it("keeps what a rules batch was, and can follow with no dialog", () => {
    followJob(rules("job-1"), "/profiles/p/custom-rules", {open: false});
    expect(peekFollowedJob()).toMatchObject({open: false, kind: "rules_batch", action: {do: "delete"}});
  });

  it("names a resumed job once", () => {
    followJob({resume: true}, "/profiles");
    const {key, jobId, resumed} = peekFollowedJob()!;
    expect(jobId).toBeUndefined();
    expect(resumed).toBe(true);
    resolveFollowedJob(key, "job-1");
    resolveFollowedJob(key, "job-2");
    expect(peekFollowedJob()?.jobId).toBe("job-1");
  });

  // Fails if "show the running job" makes a new entry over the one this tab follows: its action and, had it ended meanwhile, its end are lost.
  it("shows the job this tab already follows when the running job is asked for", () => {
    followJob(rules("job-1"), "/a");
    closeJobDialog();
    followJob({resume: true}, "/b");
    expect(peekFollowedJobs()).toHaveLength(1);
    expect(peekFollowedJob()).toMatchObject({open: true, path: "/b", jobId: "job-1", resumed: true, action: {do: "delete"}});
  });

  // Fails if a new job replaces the older entry: a job that ended between two polls would never be told.
  it("keeps an older job that was not seen to end, with its dialog closed", () => {
    followJob(rules("job-1"), "/a");
    followJob(rules("job-2"), "/a");
    expect(peekFollowedJobs().map((e) => [e.jobId, e.open])).toEqual([["job-1", false], ["job-2", true]]);
    stopFollowingJob(peekFollowedJobs()[0]!.key);
    expect(peekFollowedJobs().map((e) => e.jobId)).toEqual(["job-2"]);
  });

  it("follows a job once however often it is named, and drops a resumed entry that was never named", () => {
    followJob({resume: true}, "/a");
    followJob(rules("job-1"), "/a");
    followJob(rules("job-1"), "/a");
    expect(peekFollowedJobs().map((e) => e.jobId)).toEqual(["job-1"]);
  });

  it("announces the end of a job once for the whole session", () => {
    expect(takeJobOutcome("job-1")).toBe(true);
    expect(takeJobOutcome("job-1")).toBe(false);
    expect(takeJobOutcome("job-2")).toBe(true);
    // Stopping the follower does not forget it.
    followJob({jobId: "job-2", kind: "duplicate"}, "/a");
    stopFollowingJob(peekFollowedJob()!.key);
    expect(takeJobOutcome("job-2")).toBe(false);
  });
});

describe("a session that ends (S1-r2-4)", () => {
  it("drops the followed jobs and the New mark", () => {
    followJob({jobId: "job-1", kind: "import"}, "/profiles");
    followJob(rules("job-2"), "/profiles");
    markNewProfile("profile-1");
    runSessionEnd();
    expect(peekFollowedJobs()).toEqual([]);
    expect(peekNewProfile()).toBeNull();
  });

  it("forgets which job ends were announced, so the next session announces its own", () => {
    expect(takeJobOutcome("job-1")).toBe(true);
    runSessionEnd();
    expect(takeJobOutcome("job-1")).toBe(true);
  });
});
