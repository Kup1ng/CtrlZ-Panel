"use client";

import {toast} from "@heroui/react";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useBatchRules, useTransferRule, type BatchResult, type RulesBatch, type RuleTransfer} from "@ctrlz/api-client/hooks/rules.ts";
import {sessionGuard} from "@ctrlz/api-client/sessionEnd.ts";
import {usePathname} from "@ctrlz/i18n/navigation.ts";
import {useTranslations} from "next-intl";
import {useCallback} from "react";

import {resultLines} from "../../jobs/jobModel.ts";
import {followJob} from "../followedJob.ts";

// What a write of the Rules screens does with the answer (spec p2 3.5, 9.6): a batch, or the one-rule transfer, answers its counts at once
// (a toast says them) or, above 1,000 items, a Job, which goes to the follower of the shell (`followedJob.ts`): it shows the job dialog,
// and reads the rules again and tells a failure also after the dialog or this screen is gone (T-401-screens-3).
//
// A `409 job_running` means THIS change was not sent, because the tenant's earlier job is not done (T-401-screens-2). `run` says so with
// `false`, and the caller keeps what the person chose and shows the notice; the running job is opened only when they ask (`showRunning`).
// Any other refusal goes back to the caller, which shows it where the person is looking (the dialog that asked).
//
// The `Idempotency-Key` is one for each action of the person, made by the caller and kept for a retry of the same action (`key`).

export function useBatchRunner(profileId: string) {
  const t = useTranslations("jobs");
  const pathname = usePathname();
  const batch = useBatchRules();
  const transfer = useTransferRule();

  const say = useCallback(
    (result: BatchResult) => {
      const lines = resultLines(result);
      toast.success(lines.length === 0 ? t("result.none") : lines.map(({key, count}) => t(`result.${key}`, {count})).join(" · "));
    },
    [t],
  );

  /** Runs a batch: `true` when the change was taken (counts, or a job), `false` when it was not sent (`job_running`). Rejects with any other refusal. */
  const run = useCallback(
    async (body: RulesBatch, key?: string): Promise<boolean> => {
      // An answer that comes after the session ended is not the present person's: nothing is followed or said (S1-r3-5).
      const alive = sessionGuard();
      try {
        const result = await batch.mutateAsync({profileId, key, ...body});
        if (!alive()) return true;
        if (result.kind === "job") followJob({jobId: result.job.id, kind: "rules_batch", action: {do: body.op}}, pathname);
        else say(result.data);
        return true;
      } catch (error) {
        if (hasCode(error, "job_running")) return false;
        throw error;
      }
    },
    [batch, profileId, pathname, say],
  );

  /** Opens the job that stood in the way, under its own title. */
  const showRunning = useCallback(() => followJob({resume: true}, pathname), [pathname]);

  /** Copy or Move of one rule from its hover actions. The route answers at once, so the answer is always counts. */
  const runOne = useCallback(
    async (ruleId: string, body: RuleTransfer): Promise<boolean> => {
      const result = await transfer.mutateAsync({profileId, ruleId, ...body});
      say(result);
      return true;
    },
    [transfer, profileId, say],
  );

  return {run, runOne, showRunning, isPending: batch.isPending || transfer.isPending};
}
