import {onSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";

import type {FollowedAction, MadeFolder} from "./jobTarget.ts";

// What this browser keeps about a large job it follows (T-401). The store of followedJob.ts is memory, and the server's Job says neither which
// folder was made for an upload nor which rules batch it was. So a tab that comes back after a reload, or one opened after the first was closed,
// reads it here and does what the first would have done, and two tabs that follow one job tell its end once between them.
//
// One key per job, `ctrlz.job.<id>`: when it was kept, the verb of the action, the ids of a folder made for the file, and whether its end was
// told. Ids and a verb only, never a name or anything of the file. It goes with the session (onSessionEnd, not with the idle cover), and a key older than the server keeps
// a finished job (24 hours, D31) is dropped. Storage that is refused or absent keeps nothing: each tab then tells for itself.

const PREFIX = "ctrlz.job.";
const KEEP_MS = 24 * 60 * 60_000;
const VERBS: readonly string[] = ["copy", "move", "edit", "enable", "disable", "delete", "upload"] satisfies FollowedAction["do"][];

type Kept = {at: number; do?: FollowedAction["do"]; made?: MadeFolder; told?: true};

/** The kept record of a job, or null. What is read is checked: the folder ids of a record go into a DELETE. */
function read(jobId: string): Kept | null {
  try {
    const value = JSON.parse(window.localStorage.getItem(PREFIX + jobId) ?? "null") as Partial<Kept> | null;
    if (typeof value?.at !== "number") return null;
    const made = value.made;
    return {
      at: value.at,
      ...(typeof value.do === "string" && VERBS.includes(value.do) ? {do: value.do} : {}),
      ...(typeof made?.profileId === "string" && typeof made.folderId === "string" ? {made: {profileId: made.profileId, folderId: made.folderId}} : {}),
      ...(value.told === true ? {told: true} : {}),
    };
  } catch {
    return null;
  }
}

function write(jobId: string, kept: Kept): void {
  try {
    window.localStorage.setItem(PREFIX + jobId, JSON.stringify(kept));
  } catch {
    // This tab still follows the job; only a later one will not know what it was.
  }
}

/** The ids of every job a record is kept for. */
function keptIds(): string[] {
  try {
    const ids: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key?.startsWith(PREFIX)) ids.push(key.slice(PREFIX.length));
    }
    return ids;
  } catch {
    return [];
  }
}

/** A job is followed. Without `action` (it was found running) what an earlier tab kept stays. */
export function rememberJob(jobId: string, action?: FollowedAction): void {
  const made = action?.do === "upload" ? action.made : undefined;
  write(jobId, {
    ...(read(jobId) ?? {at: Date.now()}),
    ...(action ? {do: action.do} : {}),
    ...(made ? {made: {profileId: made.profileId, folderId: made.folderId}} : {}),
  });
}

/** What the job was for, as far as it was kept. An upload into a folder that was there before comes back with neither folder. */
export function keptAction(jobId: string): FollowedAction | undefined {
  const kept = read(jobId);
  if (!kept?.do) return undefined;
  return kept.do === "upload" ? {do: "upload", ...(kept.made ? {made: kept.made} : {})} : {do: kept.do};
}

/** True when the caller is the tab that tells how the job ended: no other has. */
export function claimJobEnd(jobId: string): boolean {
  const kept = read(jobId);
  if (kept?.told) return false;
  write(jobId, {...(kept ?? {at: Date.now()}), told: true});
  return true;
}

/** The jobs whose end no tab has told yet, oldest first. Records that are too old, or cannot be read, are dropped on the way. */
export function untoldJobs(): string[] {
  const found: {id: string; at: number}[] = [];
  for (const id of keptIds()) {
    const kept = read(id);
    if (!kept || Date.now() - kept.at > KEEP_MS) forgetJob(id);
    else if (!kept.told) found.push({id, at: kept.at});
  }
  return found.sort((a, b) => a.at - b.at).map((job) => job.id);
}

/** The API knows no such job any more. */
export function forgetJob(jobId: string): void {
  try {
    window.localStorage.removeItem(PREFIX + jobId);
  } catch {
    // Nothing of ours can be in it.
  }
}

/** The session is over: the next person at this browser is not told about, or asked for, a job of this one (S1-r2-4). */
export function forgetJobs(): void {
  for (const id of keptIds()) forgetJob(id);
}

// Not for the idle cover: the records are shared by every tab, and a forgotten tab that is covered while another one uploads would take away
// what that job needs after a reload. The session is still the same one; a later logout or login page removes them.
onSessionEnd((reason) => {
  if (reason !== "cover") forgetJobs();
});

/**
 * True when a failed job may have left an empty folder that nobody here can take away: it was an upload, and whether a folder was made for its
 * file is not known (the job was started in another browser, or nothing could be kept).
 */
export function mayLeaveFolder(kind: string, action: FollowedAction | undefined): boolean {
  return kind === "upload" && action === undefined;
}
