import type {FeedbackItem} from "@ctrlz/api-client/hooks/feedbackItems.ts";

// p7-admin-ops 8.2, the tenant side: the state of one of the user's own messages in words, and what the card shows.

export type SupportTone = "accent" | "default" | "success";

export function statusTone(status: FeedbackItem["status"]): SupportTone {
  switch (status) {
    case "new":
      return "accent";
    case "replied":
      return "success";
    case "read":
    case "closed":
      return "default";
  }
}

/** A message with an answer from the owner of the service: only a reply makes `replied`, and an answered message that was closed afterwards still has its text. */
export const hasReply = (item: Pick<FeedbackItem, "admin_reply">): boolean => item.admin_reply !== undefined && item.admin_reply !== "";

/** The first lines of a long message, so a list of them stays a list; the whole text is one press away. */
export const EXCERPT_CHARS = 280;
export function excerpt(body: string, max: number = EXCERPT_CHARS): {text: string; cut: boolean} {
  const chars = [...body];
  return chars.length <= max ? {text: body, cut: false} : {text: chars.slice(0, max).join("").trimEnd(), cut: true};
}
