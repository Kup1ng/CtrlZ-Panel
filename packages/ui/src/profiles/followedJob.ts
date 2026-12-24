"use client";

import {onSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";
import {useSyncExternalStore} from "react";

import {claimJobEnd, rememberJob, untoldJobs} from "./jobMemory.ts";
import type {FollowedAction, JobTarget} from "./jobTarget.ts";

// The jobs this tab started (Import, Duplicate, a large rules batch, a large upload) or asked to see, and is still following (S1-r1-1,
// T-401-screens-3). It is a small store like `newProfile.ts` and not state of the screen that started the job: closing the job dialog
// ("keep going in the background") or leaving the screen must not stop the follower that reads the lists again and says how the job ended.
// The one follower (`FollowedJob`) is mounted by the panel's shell, above every screen. The store is memory, so a reload forgets it: the
// follower then asks the server once what is still running and follows that, with what this browser kept of its jobs (`followFoundJobs`,
// jobMemory.ts).
//
// A tenant has one active job, so there is normally one entry. A second one appears when a new job is accepted before the follower has
// seen the end of the last (it polls every 2 seconds): the older one stays, with its dialog closed, so that its end is still told.
//
//   - `open` says the job dialog is on screen, and `path` is the page it was opened on. The shell stays mounted while the person moves, so
//     the follower closes a dialog whose page was left (S1-r2-1) and goes on following.
//   - `resumed` marks a dialog that was opened on "the running job" and not by the action that made it: it says so, under the job's kind.
//   - the ids of the jobs whose end has been announced are kept here and in jobMemory.ts, so an end is told once, however often the same job
//     is followed and in however many tabs.
// All of it belongs to one session and is dropped with it (`onSessionEnd`).

export type FollowedJobEntry = {
  /** Tells entries apart before a resumed job has an id. */
  key: number;
  jobId?: string;
  kind?: "import" | "duplicate" | "rules_batch" | "upload";
  action?: FollowedAction;
  resumed: boolean;
  open: boolean;
  path: string;
};

const NONE: readonly FollowedJobEntry[] = [];

let entries: readonly FollowedJobEntry[] = NONE;
let nextKey = 0;
const handled = new Set<string>();
const listeners = new Set<() => void>();

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};

function set(next: readonly FollowedJobEntry[]): void {
  entries = next;
  for (const listener of listeners) listener();
}

const closed = (entry: FollowedJobEntry): FollowedJobEntry => (entry.open ? {...entry, open: false} : entry);

/** Starts following a job, with its dialog open on the page `path` unless `open` is false. */
export function followJob(target: JobTarget, path: string, {open = true}: {open?: boolean} = {}): void {
  if (target.jobId) rememberJob(target.jobId, "action" in target ? target.action : undefined);
  const last = entries.at(-1);
  // "Show the running job" while this tab already follows one: that is the running job, so its entry is shown again. A new entry would
  // forget it, and if it ended before `GET /jobs/active` answered, its end would never be told.
  if (!target.jobId && last?.jobId !== undefined) {
    set([...entries.slice(0, -1).map(closed), {...last, resumed: true, open, path}]);
    return;
  }
  // A resumed entry that was never named has nothing to keep, and a replayed request names the job that is already followed.
  const rest = entries.filter((e) => e.jobId !== undefined && e.jobId !== target.jobId).map(closed);
  set([
    ...rest,
    {
      key: ++nextKey,
      open,
      path,
      resumed: target.jobId === undefined,
      ...(target.jobId ? {jobId: target.jobId} : {}),
      ...(target.kind ? {kind: target.kind} : {}),
      ...("action" in target ? {action: target.action} : {}),
    },
  ]);
}

/**
 * What the shell finds when it mounts, after a reload for one: the job the server says is running, and the jobs this browser was following
 * whose end no tab has told (jobMemory.ts). The second kind ended while nothing was there to see it; each is read once, and told. No dialog
 * opens: the person did not ask for one. A tab that already follows something is left as it is: the tenant has one active job, and an answer
 * that was late must not push an older entry over the one the person just started.
 */
export function followFoundJobs(running: {id: string; kind: NonNullable<FollowedJobEntry["kind"]>} | null): void {
  if (entries.length > 0) return;
  if (running) rememberJob(running.id);
  const found: Pick<FollowedJobEntry, "jobId" | "kind">[] = untoldJobs()
    .filter((id) => id !== running?.id)
    .map((jobId) => ({jobId}));
  // The running one last: it is the newest entry, the one "show the running job" opens.
  if (running) found.push({jobId: running.id, kind: running.kind});
  if (found.length > 0) set(found.map((job) => ({...job, key: ++nextKey, resumed: false, open: false, path: ""})));
}

/** Closes the job dialog and keeps following. */
export function closeJobDialog(): void {
  if (entries.some((e) => e.open)) set(entries.map(closed));
}

/** A resumed job has been named by `GET /jobs/active`. */
export function resolveFollowedJob(key: number, jobId: string): void {
  if (!entries.some((e) => e.key === key && e.jobId === undefined)) return;
  rememberJob(jobId);
  set(entries.map((e) => (e.key === key ? {...e, jobId} : e)));
}

/** The job has ended and its dialog is closed, or there is nothing to follow. */
export function stopFollowingJob(key: number): void {
  if (entries.some((e) => e.key === key)) set(entries.filter((e) => e.key !== key));
}

/** True the first time it is asked about a job, in this tab or another, so that its end (toast, mark) is announced once. */
export function takeJobOutcome(jobId: string): boolean {
  if (handled.has(jobId)) return false;
  handled.add(jobId);
  return claimJobEnd(jobId);
}

/** The session is over: nothing of the person who was signed in is followed or remembered (S1-r2-4). */
export function resetFollowedJob(): void {
  handled.clear();
  if (entries.length > 0) set(NONE);
}

onSessionEnd(resetFollowedJob);

/** The newest entry right now, for code that is not a render (the tests). */
export const peekFollowedJob = (): FollowedJobEntry | null => entries.at(-1) ?? null;

/** Every entry, oldest first, for the tests. */
export const peekFollowedJobs = (): readonly FollowedJobEntry[] => entries;

export function useFollowedJobs(): readonly FollowedJobEntry[] {
  return useSyncExternalStore(subscribe, () => entries, () => NONE);
}
