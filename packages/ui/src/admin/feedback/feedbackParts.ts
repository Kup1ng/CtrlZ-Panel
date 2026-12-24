import type {FeedbackStatus} from "@ctrlz/api-client/admin/hooks/feedback.ts";

import {cleanMultiline, nameLength} from "../../forms/invisible.ts";

// p7-admin-ops 8.2 as functions: the moves the status route allows, and the reply.

export const REPLY_MAX = 4000;

/** `new` to `read`; `new`, `read` and `replied` to `closed`; `closed` to `read`. Only a reply makes `replied`. */
export function statusMoves(status: FeedbackStatus): ("read" | "closed")[] {
  switch (status) {
    case "new":
      return ["read", "closed"];
    case "read":
    case "replied":
      return ["closed"];
    case "closed":
      return ["read"];
  }
}

export type ReplyProblem = "empty" | "too_long";

export function replyProblem(text: string): ReplyProblem | null {
  const clean = cleanMultiline(text);
  if (clean === "") return "empty";
  return nameLength(clean) > REPLY_MAX ? "too_long" : null;
}

/** Whether the item came with the context the tenant agreed to send (a false positive or negative from the domain test). */
export function hasContext(context: {reported_domain?: string; endpoint_id?: string; profile_id?: string; action?: string; stage?: number; ref?: string} | undefined): boolean {
  return context !== undefined && Object.values(context).some((v) => v !== undefined && v !== "");
}
