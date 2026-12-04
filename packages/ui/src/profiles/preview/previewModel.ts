import type {Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import type {PreviewItem, PreviewOutcome, PreviewPoint, PreviewResult} from "@ctrlz/api-client/hooks/preview.ts";

// The rules of the filter-mode preview screens (spec p5-analytics 9.2, 9.3, T-151 to T-153), kept out of the components so they are tested with no DOM.

export type PreviewAccess = {
  /** A mode choice opens the preview dialog instead of applying at once (T-147 turns this off when there is nothing to replay). */
  ask: boolean;
  /** The profile has Endpoints but none of them is at the Full level: the menu says why there is no preview (`analytics.preview_full_only`). */
  note: boolean;
};

/**
 * Whether choosing a mode asks for a preview first. With no Endpoint on the profile, or none at the Full level, there is no log to replay and
 * the choice applies at once. While the Endpoints are still being read the answer is "ask": the dialog then finds out for itself (the API's
 * 409 `preview_unavailable`), and a choice is never applied unseen by a guess.
 *
 * A Full Endpoint is one whose `profile_id` or `profile2_id` is the profile (p5 9.3); a client or a schedule window that binds the profile alone does not count.
 */
export function previewAccess(profileId: string, refCount: number, endpoints: readonly Endpoint[] | undefined): PreviewAccess {
  if (refCount === 0) return {ask: false, note: false};
  if (endpoints === undefined) return {ask: true, note: false};
  const mine = endpoints.filter((e) => e.profile_id === profileId || e.profile2_id === profileId);
  if (mine.some((e) => e.analytics_level === "full")) return {ask: true, note: false};
  return {ask: false, note: mine.length > 0};
}

// ---- the list ----

export type PreviewSort = "queries" | "name";
export const PREVIEW_SORTS: readonly PreviewSort[] = ["queries", "name"];

/** The record types a person knows by name; any other number is shown as `TYPEn`. */
const QTYPES: Readonly<Record<number, string>> = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"};
export const qtypeLabel = (qtype: number): string => QTYPES[qtype] ?? `TYPE${qtype}`;

/** A case-blind match on the name or the record type. An empty query keeps everything. */
export function matchItems(items: readonly PreviewItem[], query: string): PreviewItem[] {
  const q = query.trim().toLowerCase();
  if (q === "") return [...items];
  return items.filter((i) => i.name.toLowerCase().includes(q) || qtypeLabel(i.qtype).toLowerCase() === q);
}

/** The most queried first, or by name; a tie on queries falls back to the name so the order never jumps between two reads. */
export function sortItems(items: readonly PreviewItem[], sort: PreviewSort): PreviewItem[] {
  const byName = (a: PreviewItem, b: PreviewItem) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.qtype - b.qtype);
  return [...items].sort(sort === "queries" ? (a, b) => b.queries - a.queries || byName(a, b) : byName);
}

/**
 * A name can become a rule only when it is a plain host name. `qname_norm` holds a byte it cannot show as `\DDD`, and the rule dialog would
 * refuse such a name, so the row offers no Add rule instead of a dialog that always fails.
 */
export const canAddRule = (item: Pick<PreviewItem, "name">): boolean => item.name !== "" && !item.name.includes("\\");

/** The stages where something of the profile's own (a rule, a place or a service) decided: the part of the answer that a mode does not move. */
export const OWN_STAGES: readonly PreviewOutcome["stage"][] = ["rule", "geo", "service"];
export const decidedByOwn = (o: PreviewOutcome): boolean => OWN_STAGES.includes(o.stage);

// ---- the result ----

/** `PreviewPoint.t` is Unix seconds; the chart and the format take milliseconds. */
export const chartPoints = (series: readonly PreviewPoint[]): {t: number; queries: number}[] => series.map((p) => ({t: p.t * 1000, queries: p.queries}));

/** The Partial Data badge shows when coverage has a reason (p5 6.5, T-284). A share under 1 with no reason is the badge's quiet case: nothing is said. */
export const isPartial = (r: Pick<PreviewResult, "reasons">): boolean => r.reasons.length > 0;

/** Nothing changed: the mode moves no name that was asked in the window. */
export const noChange = (r: Pick<PreviewResult, "changed">): boolean => r.changed === 0;

/** The most names a preview judges (p5 9.2 step 2): the busiest 50,000. */
export const PREVIEW_NAME_LIMIT = 50_000;

/** How many rows a page of the list shows; "Show more" adds one page. 2,000 rows at once would be a long, slow list on a phone. */
export const PAGE_ROWS = 100;
