import {queryOptions, useMutation, useQuery} from "@tanstack/react-query";

import {isUserPresent} from "../activity.ts";
import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";
import {isTerminalJobError} from "./jobs.ts";
import {previewKeys} from "./profileKeys.ts";
import {isUuid} from "./support.ts";

// Spec p5-analytics 9. The preview of a filter's mode: `POST /profiles/{id}/filters/{filter_id}/preview` queues a job and answers its id,
// and `GET .../preview/{job_id}` reads it, polled every 2 seconds until it has ended. The result is kept for an hour on the server, so a job
// that is asked for later is `stale` (the profile or a floor moved) or gone (404), and the screen offers to run it again.

export type PreviewJob = components["schemas"]["PreviewJob"];
export type PreviewResult = components["schemas"]["PreviewResult"];
export type PreviewItem = components["schemas"]["PreviewItem"];
export type PreviewOutcome = components["schemas"]["PreviewOutcome"];
export type PreviewPoint = components["schemas"]["PreviewPoint"];

/** The windows the screen offers, in days. The API accepts 1 to 7 and refuses one above the raw retention with 422 on `/window_days`. */
export const PREVIEW_WINDOWS = [1, 3, 7] as const;
export const PREVIEW_POLL_MS = 2_000;

export const isPreviewFinished = (job: Pick<PreviewJob, "status"> | undefined): boolean =>
  job?.status === "done" || job?.status === "failed" || job?.status === "cancelled";

/** Every 2 s while the job runs and a person is at the page; never once it has ended or the API said that there is no such job (404 and the other final 4xx). */
export const previewRefetchInterval = (job: PreviewJob | undefined, error?: unknown): number | false => {
  if (isPreviewFinished(job) || isTerminalJobError(error)) return false;
  return isUserPresent() ? PREVIEW_POLL_MS : false;
};

export const previewJobQuery = (profileId: string | undefined, filterId: string | undefined, jobId: string | undefined) =>
  queryOptions({
    queryKey: previewKeys.job(profileId ?? "", filterId ?? "", jobId ?? ""),
    queryFn: async ({signal}) =>
      required(await api.GET("/profiles/{id}/filters/{filter_id}/preview/{job_id}", {params: {path: {id: profileId!, filter_id: filterId!, job_id: jobId!}}, signal})),
    enabled: isUuid(profileId) && filterId !== undefined && isUuid(jobId),
    retry: shouldRetry,
    refetchInterval: (query) => previewRefetchInterval(query.state.data, query.state.error),
  });

/** The job `jobId` of one filter of one profile. Off while `jobId` is `undefined`, which is the dialog before the first run. */
export function usePreviewJob(profileId: string | undefined, filterId: string | undefined, jobId: string | undefined) {
  return useQuery(previewJobQuery(profileId, filterId, jobId));
}

export type StartPreviewVars = {profileId: string; filterId: string; targetMode: string; windowDays: number};

/**
 * `POST .../preview`. 409 `preview_unavailable` (no Endpoint of the profile is at the Full level), 409 `job_running` (the tenant has one
 * preview going), 422 on `/target_mode` or `/window_days`, 404 for a profile or filter that is not there. A locked profile is allowed: a
 * preview is a read (P2 7.3). The answer is the id of the job.
 */
export function useStartFilterPreview() {
  return useMutation({
    mutationFn: async ({profileId, filterId, targetMode, windowDays}: StartPreviewVars) =>
      required(
        await api.POST("/profiles/{id}/filters/{filter_id}/preview", {
          params: {path: {id: profileId, filter_id: filterId}},
          body: {target_mode: targetMode, window_days: windowDays},
        }),
      ).job_id,
  });
}
