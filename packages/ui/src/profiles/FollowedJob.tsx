"use client";

import {toast} from "@heroui/react";
import {isApiError} from "@ctrlz/api-client/errors.ts";
import {activeJobQueryOptions, isJobFinished, isTerminalJobError, useActiveJob, type Job} from "@ctrlz/api-client/hooks/jobs.ts";
import {folderListQuery, useDeleteFolder} from "@ctrlz/api-client/hooks/rules.ts";
import {onSessionEnd, sessionGuard} from "@ctrlz/api-client/sessionEnd.ts";
import {usePathname, useRouter} from "@ctrlz/i18n/navigation.ts";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useEffect} from "react";

import {JobDialog} from "../jobs/JobDialog.tsx";
import {jobErrorText, resultLines} from "../jobs/jobModel.ts";
import {useJobOutcome} from "../jobs/useJobOutcome.ts";
import {closeJobDialog, followFoundJobs, resolveFollowedJob, stopFollowingJob, takeJobOutcome, useFollowedJobs, type FollowedJobEntry} from "./followedJob.ts";
import {forgetJob, keptAction, mayLeaveFolder} from "./jobMemory.ts";
import type {FollowedAction, MadeFolder} from "./jobTarget.ts";
import {markNewProfile} from "./newProfile.ts";
import {useAnnounceFlagged} from "./profileCreated.ts";
import {profileHref} from "./profileRoutes.ts";
import {madeFolderIsEmpty} from "./rules/uploadCleanup.ts";

// Spec p2 9.2, 9.6 (T-134, T-136, T-401-screens-3). The follower of the jobs of `followedJob.ts`: Import, Duplicate, a large rules batch and
// a large upload. The panel's shell mounts it once, above every screen, so a job is followed with its dialog open, after it is closed
// ("keep going in the background") and after the person has moved on. It ends with the job: when the job is done or failed AND the dialog
// is closed, the entry is dropped.
//
// The shell mounts it again after a reload, a new sign-in or the idle cover, each of which empties the store: every mount asks
// `GET /jobs/active` once, so a job that is still running is followed again, and so is one that this browser followed and that ended with
// no tab to see it (jobMemory.ts, which also says what each was). Nothing is polled when there is neither. A job this browser knows nothing
// of (started on another device, or in a session that has ended since) is followed by its kind alone: a failed upload then says that an empty
// folder may remain, since whether one was made cannot be known.
//
// What the end of a job does:
//   - the lists and counters the job may have changed are read again (`useJob`, `invalidateAfterJob`);
//   - a failure with the dialog closed is a toast that stays until it is dismissed, with what failed and why: nothing else would ever say it;
//   - a finished rules batch or upload with the dialog closed is a toast with its counts (the dialog shows them when it is open);
//   - a failed upload into a folder that was made for its file takes that folder away again, while it is still empty;
//   - a finished Import or Duplicate offers to open the new profile, says which destinations act as Bypass (`flagged`) and marks the
//     profile "New" (`Job.profile_id`).
//
// The store outlives the screens, so what is in it is not taken as it is (S1-r2-1, S1-r2-5):
//   - the job dialog belongs to the page it was opened on; a move to another page closes it and the job is still followed;
//   - the end of a job is announced once for the whole session (`takeJobOutcome`);
//   - a job that the API answers with a final 4xx (swept after 24 hours, deleted with its profile) and a resumed job that no answer
//     named are not followed once their dialog is closed: there is nothing left to wait for, and a poll nobody sees must not go on.

/** The failure toasts that are still up. They name a profile's rules or a folder, so they go when the session does. */
const failureToasts = new Set<string>();

onSessionEnd(() => {
  for (const id of failureToasts) toast.close(id);
  failureToasts.clear();
});

export function FollowedJob() {
  useFindJobs();
  return useFollowedJobs().map((entry) => <Follower key={entry.key} entry={entry} />);
}

/** Asks once per mount for the tenant's running job. It is not a subscribed query: a later focus of the tab must not pick up new ones. */
function useFindJobs() {
  const queryClient = useQueryClient();
  useEffect(() => {
    // An answer that arrives after this session ended is not the present person's (S1-r3-5).
    const alive = sessionGuard();
    queryClient.fetchQuery(activeJobQueryOptions()).then(
      (job) => {
        if (alive()) followFoundJobs(job);
      },
      // Nothing to say: the person asked for nothing. The jobs this browser kept do not depend on this answer and are followed all the
      // same, each under its own retries: the shell mounts once per full load, so there may be no second question for a long time.
      () => {
        if (alive()) followFoundJobs(null);
      },
    );
  }, [queryClient]);
}

const MAKES_A_PROFILE: readonly Job["kind"][] = ["import", "duplicate"];

/**
 * The title of the action that made a rules batch or an upload, in the words of its own screen. None for an upload into a folder that was there
 * before, read back from jobMemory.ts: the folder's name is not kept, and the job's kind names it instead.
 */
function useActionTitle(): (action: FollowedAction) => string | undefined {
  const r = useTranslations("rules");
  return (action) => {
    if (action.do === "upload") return action.made ? r("upload.titleNew") : action.folder === undefined ? undefined : r("upload.title", {name: action.folder});
    return r(action.do === "delete" ? "batch.deleteJob" : `batch.${action.do}Title`);
  };
}

/** Takes away the folder an upload made for its file, after the job failed. Best effort: a folder left behind is empty and can be deleted by hand. */
function useRemoveMadeFolder(): (made: MadeFolder) => Promise<void> {
  const queryClient = useQueryClient();
  const deleteFolder = useDeleteFolder();
  return async (made) => {
    // Neither the read nor the delete may go out under the next person's session.
    const alive = sessionGuard();
    try {
      const folders = await queryClient.fetchQuery({...folderListQuery(made.profileId), staleTime: 0});
      if (alive() && madeFolderIsEmpty(folders, made.folderId)) await deleteFolder.mutateAsync(made);
    } catch {
      // The job's failure is told anyway; there is nothing more to say about its empty folder.
    }
  };
}

function Follower({entry}: {entry: FollowedJobEntry}) {
  const t = useTranslations("profiles");
  const j = useTranslations("jobs");
  const e = useTranslations("errors");
  const actionTitle = useActionTitle();
  const flagged = useAnnounceFlagged();
  const removeMadeFolder = useRemoveMadeFolder();
  const router = useRouter();
  const pathname = usePathname();

  // The dialog is on screen only on the page it was opened on; a stale one is closed here, in the same commit it was found in.
  const shown = entry.open && entry.path === pathname;
  useEffect(() => {
    if (entry.open && !shown) closeJobDialog();
  }, [entry.open, shown]);

  // A resumed job has no id yet: the first answer of `GET /jobs/active` names it, and the store keeps it.
  const active = useActiveJob({enabled: entry.jobId === undefined});
  const named = active.isFetching ? undefined : (active.data?.id ?? undefined);
  const nothingActive = entry.jobId === undefined && !active.isPending && !active.isFetching && active.data === null;
  useEffect(() => {
    if (entry.jobId === undefined && named !== undefined) resolveFollowedJob(entry.key, named);
  }, [entry.key, entry.jobId, named]);
  // The job ended before the person looked at it, and the dialog is closed: nothing to follow.
  // A failed question is the same: with the dialog closed there is no one to retry it.
  const unnamed = entry.jobId === undefined && (nothingActive || active.isError);
  useEffect(() => {
    if (unnamed && !shown) stopFollowingJob(entry.key);
  }, [entry.key, unnamed, shown]);

  // What the job was for: what this entry was made with, else what an earlier tab of this browser kept.
  const actionOf = (jobId: string) => entry.action ?? keptAction(jobId);
  const nameOf = (kind: Job["kind"], action: FollowedAction | undefined) => (action && actionTitle(action)) ?? j(`kind.${kind}`);

  const query = useJobOutcome(entry.jobId, {
    onDone: (done) => {
      if (!takeJobOutcome(done.id)) return;
      if (!MAKES_A_PROFILE.includes(done.kind)) {
        if (shown) return;
        const lines = resultLines(done.result);
        toast.success(nameOf(done.kind, actionOf(done.id)), {
          timeout: 10000,
          description: lines.length === 0 ? j("result.none") : lines.map(({key, count}) => j(`result.${key}`, {count})).join(" · "),
        });
        return;
      }
      flagged(done.result?.flagged ?? 0);
      if (done.profile_id) {
        markNewProfile(done.profile_id);
        // The person may be on another page by now, so the profile is offered, not opened (PR-07).
        const id = done.profile_id;
        const toastId = toast.success(t("dialogs.job.ready"), {
          timeout: 10000,
          actionProps: {
            children: t("dialogs.job.open"),
            onPress: () => {
              toast.close(toastId);
              router.push(profileHref(id, "filters"));
            },
          },
        });
      }
    },
    onFailed: (failed) => {
      // The tab that tells the failure is the one that takes the folder away, so that is done once too.
      if (!takeJobOutcome(failed.id)) return;
      const action = actionOf(failed.id);
      if (action?.do === "upload" && action.made) void removeMadeFolder(action.made);
      if (shown) return;
      const error = jobErrorText(failed.error);
      const reason = error.namespace === "jobs" ? j(error.key) : e(error.key, {retryAfterS: 0});
      const folder = mayLeaveFolder(failed.kind, action) ? ` ${j("error.folderMayRemain")}` : "";
      failureToasts.add(toast.danger(j("error.title"), {timeout: 0, description: `${nameOf(failed.kind, action)}: ${reason}${folder}`}));
    },
  });

  // Swept, or deleted with its profile: a later load must not ask for it again.
  const gone = isApiError(query.error) && query.error.status === 404;
  useEffect(() => {
    if (gone && entry.jobId !== undefined) forgetJob(entry.jobId);
  }, [entry.jobId, gone]);

  const over = isJobFinished(query.data) || isTerminalJobError(query.error);
  useEffect(() => {
    if (over && !shown) stopFollowingJob(entry.key);
  }, [entry.key, over, shown]);

  const own = entry.kind === "import" || entry.kind === "duplicate" ? t(`dialogs.job.${entry.kind}`) : entry.action ? actionTitle(entry.action) : undefined;

  // The dialog of a followed upload says it too: with it open, the failure is told there and not in a toast.
  const failed = query.data?.state === "failed" ? query.data : undefined;
  const note = failed && mayLeaveFolder(failed.kind, actionOf(failed.id)) ? j("error.folderMayRemain") : undefined;

  return <JobDialog isOpen={shown} onClose={closeJobDialog} jobId={entry.jobId} resume={entry.resumed} title={entry.resumed ? undefined : own} failureNote={note} />;
}
