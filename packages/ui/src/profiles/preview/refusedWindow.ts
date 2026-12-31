import {onSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";

// The longest preview period the API has refused for this tenant (C5-r2-3). A tenant whose raw retention is 1 or 3 days is told so by a 422 on
// `/window_days`, and every such refusal still costs one of the day's 20 preview starts (the budget is charged before the handler runs). The
// dialog used to learn the bound in component state, so each opening began at 7 days and spent the budget again; this module keeps what it
// learned for the rest of the session, so a later opening starts at the longest period that can work. It is dropped with the session
// (`onSessionEnd`), and a session is one tenant, so another tenant's retention is never read from it.

let refused: number | null = null;

/** The shortest period refused so far in this session, or `null` when none was. */
export const refusedPreviewWindow = (): number | null => refused;

/** Records a refusal of `days`; a longer period than one already refused teaches nothing. */
export function noteRefusedPreviewWindow(days: number): void {
  refused = refused === null ? days : Math.min(refused, days);
}

onSessionEnd(() => {
  refused = null;
});
