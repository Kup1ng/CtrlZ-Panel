import {runSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";
import {afterEach, beforeEach, describe, expect, it, vi} from "vitest";

import {claimJobEnd, forgetJob, keptAction, mayLeaveFolder, rememberJob, untoldJobs} from "./jobMemory.ts";

// T-401: what a later tab, or a second one, knows of a large job that this browser followed.

const made = {profileId: "profile-1", folderId: "folder-1"};

function storage() {
  const map = new Map<string, string>();
  return {
    map,
    get length() {
      return map.size;
    },
    key: (i: number) => [...map.keys()][i] ?? null,
    removeItem: (k: string) => void map.delete(k),
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => void map.set(k, v),
  };
}

let local: ReturnType<typeof storage>;

beforeEach(() => {
  local = storage();
  vi.stubGlobal("window", {localStorage: local});
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("what is kept of a followed job", () => {
  // Mutations caught: the folder made for the file is not kept (a later tab cannot take it away); the verb of a batch is lost.
  it("gives a later tab the action of the first", () => {
    rememberJob("job-1", {do: "upload", made});
    rememberJob("job-2", {do: "delete"});
    expect(keptAction("job-1")).toEqual({do: "upload", made});
    expect(keptAction("job-2")).toEqual({do: "delete"});
    expect([...local.map.keys()]).toEqual(["ctrlz.job.job-1", "ctrlz.job.job-2"]);
  });

  // Mutations caught: a folder's name is written to storage; an upload into a folder that was there comes back as one nothing is known of.
  it("keeps no name, and knows that such an upload made no folder", () => {
    rememberJob("job-1", {do: "upload", folder: "Streaming"});
    expect(local.map.get("ctrlz.job.job-1")).not.toContain("Streaming");
    expect(keptAction("job-1")).toEqual({do: "upload"});
    expect(mayLeaveFolder("upload", keptAction("job-1"))).toBe(false);
  });

  // Mutations caught: the warning is dropped for an unknown upload, or said of a job that makes no folder.
  it("says a folder may remain only for an upload nothing is known of", () => {
    rememberJob("job-1");
    expect(keptAction("job-1")).toBeUndefined();
    expect(mayLeaveFolder("upload", keptAction("job-1"))).toBe(true);
    expect(mayLeaveFolder("rules_batch", undefined)).toBe(false);
    expect(mayLeaveFolder("upload", {do: "upload", made})).toBe(false);
  });

  // Mutation caught: finding the job running again writes a fresh record over the one that names the folder, or over the told mark.
  it("keeps what was known when the job is found running again", () => {
    rememberJob("job-1", {do: "upload", made});
    rememberJob("job-1");
    expect(keptAction("job-1")).toEqual({do: "upload", made});
    claimJobEnd("job-1");
    rememberJob("job-1");
    expect(claimJobEnd("job-1")).toBe(false);
  });

  // Mutations caught: every tab tells the end; the claim drops what the teller needs to take the folder away.
  it("lets one caller claim the end, and keeps the action for it", () => {
    rememberJob("job-1", {do: "upload", made});
    expect(claimJobEnd("job-1")).toBe(true);
    expect(claimJobEnd("job-1")).toBe(false);
    expect(keptAction("job-1")).toEqual({do: "upload", made});
    expect(untoldJobs()).toEqual([]);
  });

  // Mutations caught: records pile up for ever; an unreadable one stops the others from being read.
  it("lists the untold jobs oldest first, and drops what is too old or unreadable", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-24T12:00:00Z"));
    local.map.set("ctrlz.job.old", JSON.stringify({at: Date.now() - 25 * 60 * 60_000}));
    local.map.set("ctrlz.job.broken", "{");
    local.map.set("ctrlz.job.later", JSON.stringify({at: Date.now() - 1_000}));
    local.map.set("ctrlz.job.earlier", JSON.stringify({at: Date.now() - 2_000}));
    local.map.set("ctrlz.haptics", "1");
    expect(untoldJobs()).toEqual(["earlier", "later"]);
    expect([...local.map.keys()].sort()).toEqual(["ctrlz.haptics", "ctrlz.job.earlier", "ctrlz.job.later"]);
  });

  // Mutation caught: what storage holds goes into a DELETE unchecked.
  it("takes no folder from a record that does not hold two ids and a known verb", () => {
    local.map.set("ctrlz.job.job-1", JSON.stringify({at: 1, do: "upload", made: {profileId: 7, folderId: "folder-1"}}));
    local.map.set("ctrlz.job.job-2", JSON.stringify({at: 1, do: "format"}));
    expect(keptAction("job-1")).toEqual({do: "upload"});
    expect(keptAction("job-2")).toBeUndefined();
  });

  it("forgets one job when the API no longer knows it", () => {
    rememberJob("job-1", {do: "delete"});
    rememberJob("job-2", {do: "delete"});
    forgetJob("job-1");
    expect(untoldJobs()).toEqual(["job-2"]);
  });

  // Mutation caught: the next person at this browser is asked about, or told of, the last one's jobs.
  it("goes with the session, and only its own keys do", () => {
    local.map.set("ctrlz.haptics", "1");
    rememberJob("job-1", {do: "upload", made});
    rememberJob("job-2");
    runSessionEnd();
    expect([...local.map.keys()]).toEqual(["ctrlz.haptics"]);
  });

  // Mutation caught: one forgotten tab's idle cover wipes the records that another tab's running job needs.
  it("stays through the idle cover, which ends no session in the panel", () => {
    rememberJob("job-1", {do: "upload", made});
    runSessionEnd("cover");
    expect(keptAction("job-1")).toEqual({do: "upload", made});
  });

  // Mutation caught: refused storage throws into the follower, or silences every tab.
  it("keeps nothing and lets each tab tell when storage is refused", () => {
    vi.stubGlobal("window", {
      get localStorage(): never {
        throw new Error("denied");
      },
    });
    expect(() => rememberJob("job-1", {do: "delete"})).not.toThrow();
    expect(keptAction("job-1")).toBeUndefined();
    expect(claimJobEnd("job-1")).toBe(true);
    expect(untoldJobs()).toEqual([]);
    expect(() => forgetJob("job-1")).not.toThrow();
  });
});
