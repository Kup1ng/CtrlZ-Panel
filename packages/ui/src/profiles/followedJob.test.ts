import {runSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import {closeJobDialog, followFoundJobs, followJob, peekFollowedJob, peekFollowedJobs, resetFollowedJob, resolveFollowedJob, stopFollowingJob, takeJobOutcome} from "./followedJob.ts";
import {keptAction} from "./jobMemory.ts";
import {markNewProfile, peekNewProfile} from "./newProfile.ts";

// S1-r2-1, S1-r2-4 and T-401-screens-3: the store of the followed jobs belongs to one session, its dialog to one page, and the end of a
// job is announced once. (What the follower does with an entry is the e2e of profiles.jobs.spec.ts and profiles.gate.spec.ts.)

beforeEach(() => {
  const map = new Map<string, string>();
  vi.stubGlobal("window", {
    localStorage: {
      get length() {
        return map.size;
      },
      key: (i: number) => [...map.keys()][i] ?? null,
      removeItem: (k: string) => void map.delete(k),
      getItem: (k: string) => map.get(k) ?? null,
      setItem: (k: string, v: string) => void map.set(k, v),
    },
  });
});

afterEach(() => {
  runSessionEnd();
  vi.unstubAllGlobals();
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

// T-401: after a reload the store is empty, and the job the server still runs is put back so that its end is told.
describe("a job found running", () => {
  // Mutations caught: it is not followed; its dialog opens by itself.
  it("is followed with its dialog closed", () => {
    followFoundJobs({id: "job-1", kind: "upload"});
    expect(peekFollowedJobs()).toEqual([{key: expect.any(Number), jobId: "job-1", kind: "upload", resumed: false, open: false, path: ""}]);
  });

  // Mutations caught: a late answer closes the dialog the person just opened, or takes its place as the newest entry.
  it("leaves a tab that already follows something as it is", () => {
    followJob(rules("job-2"), "/a");
    followFoundJobs({id: "job-1", kind: "rules_batch"});
    expect(peekFollowedJobs()).toHaveLength(1);
    expect(peekFollowedJob()).toMatchObject({jobId: "job-2", open: true});
  });

  it("is the job that 'show the running job' opens", () => {
    followFoundJobs({id: "job-1", kind: "rules_batch"});
    followJob({resume: true}, "/a");
    expect(peekFollowedJobs()).toHaveLength(1);
    expect(peekFollowedJob()).toMatchObject({jobId: "job-1", open: true, path: "/a", resumed: true});
  });
});

// A reload, or a tab opened after the first was closed: the store is new (`resetFollowedJob`), what the browser kept is not.
describe("a tab that comes after (T-401)", () => {
  const made = {profileId: "profile-1", folderId: "folder-1"};

  // Mutations caught: following a job keeps nothing; a job that ended with no tab open is never read again, so its failure is told to nobody.
  it("follows a job that ended meanwhile, and knows the folder made for it", () => {
    followJob({jobId: "job-1", kind: "upload", action: {do: "upload", made}}, "/a");
    resetFollowedJob();
    followFoundJobs(null);
    expect(peekFollowedJobs()).toEqual([{key: expect.any(Number), jobId: "job-1", resumed: false, open: false, path: ""}]);
    expect(keptAction("job-1")).toEqual({do: "upload", made});
  });

  // Mutations caught: a told job is followed and told again after every load; the running job is not the newest entry.
  it("leaves out a job whose end was told, and puts the running one last", () => {
    followJob(rules("job-1"), "/a");
    followJob(rules("job-2"), "/a");
    takeJobOutcome("job-1");
    resetFollowedJob();
    followFoundJobs({id: "job-3", kind: "rules_batch"});
    expect(peekFollowedJobs().map((e) => e.jobId)).toEqual(["job-2", "job-3"]);
  });

  // Mutation caught: the job that "show the running job" named is not kept, so a job that ends over a reload is lost.
  it("keeps a job that was named after it was asked for", () => {
    followJob({resume: true}, "/a");
    resolveFollowedJob(peekFollowedJob()!.key, "job-1");
    resetFollowedJob();
    followFoundJobs(null);
    expect(peekFollowedJobs().map((e) => e.jobId)).toEqual(["job-1"]);
  });

  // Mutation caught: the end is remembered per tab only, so two tabs that follow one job both tell it.
  it("does not tell an end that another tab told", () => {
    expect(takeJobOutcome("job-1")).toBe(true);
    resetFollowedJob();
    expect(takeJobOutcome("job-1")).toBe(false);
  });

  // Mutation caught: what was kept survives the session, and the next person's shell asks for it.
  it("finds nothing after the session ended", () => {
    followJob(rules("job-1"), "/a");
    runSessionEnd();
    followFoundJobs(null);
    expect(peekFollowedJobs()).toEqual([]);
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
