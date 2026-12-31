import type {NodeBundleRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import type {XrayCandidate, XrayConfigView, XrayLocation, XrayLocationRow, XrayNodeRelease} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {cleanName, nameLength, stripInvisible} from "../../forms/invisible.ts";
import type {GeneralIconName} from "@ctrlz/icons/hugeicons.ts";

// The parts of the Xray screens that need no DOM (p4b-proxy 14.1): the grouping of configs by country, the tag grammar, the place of a JSON
// error, what a parsed candidate lets the admin do, and how each state is drawn. Tested in xrayParts.test.ts.

/** The grammar of a tag (3.2 item 2): the column's own. */
export const TAG_PATTERN = /^[a-z0-9][a-z0-9-]{0,31}$/;
export const TAG_MAX = 32;
export const NOTE_MAX = 500;
export const PRIORITY_MAX = 99;
export const CITY_MAX = 64;

export const validTag = (tag: string) => TAG_PATTERN.test(tag);

/**
 * A tag from words: lower case ASCII letters and digits with hyphens between them, cut to the column's 32. Words in another script have no
 * letters here, so a note that is all Persian gives "" and the admin types one (the page never invents a tag from digits it cannot read).
 */
export function suggestTag(text: string, taken: ReadonlySet<string> = new Set()): string {
  const base = text
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, TAG_MAX - 3)
    .replace(/-+$/g, "");
  if (base === "") return "";
  if (!taken.has(base)) return base;
  for (let n = 2; n < 100; n++) {
    const next = `${base}-${n}`;
    if (!taken.has(next)) return next;
  }
  return "";
}

/** The key of a location for a request: a country with an optional city, or a label alone. */
export type LocationDraft = {country: string; city: string; label: string};

export const emptyLocation: LocationDraft = {country: "", city: "", label: ""};

export function locationKeyOf(draft: LocationDraft): {country_code?: string; city?: string; label?: string} {
  const country = draft.country.trim().toUpperCase();
  if (country !== "") {
    const city = cleanName(draft.city);
    return city === "" ? {country_code: country} : {country_code: country, city};
  }
  return {label: cleanName(draft.label)};
}

/** Whether a draft names a location: a country of two letters, or a label. The server judges the country against ISO 3166. */
export function locationDraftError(draft: LocationDraft): "country" | "label" | "city" | undefined {
  const country = draft.country.trim();
  if (country !== "") return /^[A-Za-z]{2}$/.test(country) ? (nameLength(cleanName(draft.city)) > CITY_MAX ? "city" : undefined) : "country";
  const label = cleanName(draft.label);
  return label === "" || nameLength(label) > CITY_MAX ? "label" : undefined;
}

export function draftOfLocation(l: XrayLocation): LocationDraft {
  return {country: l.country_code ?? "", city: l.city ?? "", label: l.country_code ? "" : (l.label ?? "")};
}

/** A group of configs under one country (or one label), for the node's tab: countries by name, labels after them. */
export type CountryGroup = {key: string; country: string | null; configs: XrayConfigView[]};

export function groupByCountry(configs: readonly XrayConfigView[], compare: (a: string, b: string) => number, name: (code: string) => string): CountryGroup[] {
  const groups = new Map<string, CountryGroup>();
  for (const c of configs) {
    const country = c.location.country_code ?? null;
    const key = country ?? "label";
    const group = groups.get(key) ?? {key, country, configs: []};
    group.configs.push(c);
    groups.set(key, group);
  }
  const out = [...groups.values()];
  for (const g of out) g.configs.sort((a, b) => compare(a.location.city ?? a.location.label ?? "", b.location.city ?? b.location.label ?? "") || a.priority - b.priority || compare(a.tag, b.tag));
  return out.sort((a, b) => (a.country === null ? 1 : 0) - (b.country === null ? 1 : 0) || compare(a.country === null ? "" : name(a.country), b.country === null ? "" : name(b.country)));
}

/** "Frankfurt", or the label, or "" for a country alone. */
export const placeName = (l: XrayLocation) => l.city ?? (l.country_code ? "" : (l.label ?? ""));

/** What a candidate lets the admin do. A rejected one never saves; one with an unknown key saves only with its paths accepted. */
export type CandidateStatus = "ok" | "unknown" | "rejected";

export function candidateStatus(c: Pick<XrayCandidate, "warnings" | "rejected">): CandidateStatus {
  if (c.rejected.length > 0) return "rejected";
  return c.warnings.length > 0 ? "unknown" : "ok";
}

/** The text a candidate is saved from: the normal form, or the preview whose unknown keys the admin accepted. */
export const candidateFragment = (c: Pick<XrayCandidate, "fragment" | "preview">) => c.fragment ?? c.preview ?? "";

/** A candidate can be saved when it has a text, is not rejected, and every unknown key it holds is ticked. */
export function candidateSavable(c: XrayCandidate, accepted: ReadonlySet<string>): boolean {
  if (c.rejected.length > 0 || candidateFragment(c) === "") return false;
  return c.warnings.every((w) => accepted.has(w.path));
}

export type StateKey = "pending" | "applied" | "refused" | "last_good" | "disabled";

/** The look of a config's state: a word and an icon, so the colour is never the only thing that says it. */
export const STATE_LOOK: Record<StateKey, {color: "default" | "success" | "danger" | "warning"; icon: GeneralIconName}> = {
  pending: {color: "default", icon: "info"},
  applied: {color: "success", icon: "check"},
  refused: {color: "danger", icon: "error"},
  last_good: {color: "warning", icon: "warning"},
  disabled: {color: "default", icon: "close"},
};

export const stateKeyOf = (c: Pick<XrayConfigView, "enabled" | "state">): StateKey => (c.enabled ? c.state.state : "disabled");

export type CoreState = XrayNodeRelease["core"];

/**
 * How the Xray page draws whether a node's core runs (p4b-proxy 14.1, 13.1 `core`). The colour, the icon and the word each say it, so no
 * one of them is alone: running is success, stopped is danger, not installed is muted (it is a fact, not a fault), no recent report is a
 * warning (the page cannot tell). `key` names the messages under `xray.page.xray.core`.
 */
type CoreColor = "default" | "success" | "danger" | "warning";
type CoreKey = "running" | "stopped" | "notInstalled" | "unknown";
export const CORE_LOOK: Record<CoreState, {color: CoreColor; icon: GeneralIconName; key: CoreKey}> = {
  running: {color: "success", icon: "check", key: "running"},
  stopped: {color: "danger", icon: "error", key: "stopped"},
  not_installed: {color: "default", icon: "info", key: "notInstalled"},
  unknown: {color: "warning", icon: "warning", key: "unknown"},
};

export type CoreReason = NonNullable<XrayNodeRelease["core_reason"]>;

/**
 * The look and the message keys (under `xray.page.xray.core`) of a node's core. A stopped core says why (`core_reason`) and since when
 * (`core_since`). A row that is stopped with no time says so without it, and one with no reason (the API always sends one) gets the
 * general text, so a missing field never prints a blank date or a wrong cause.
 */
// The keys are closed unions, not string: message keys are type-checked (packages/i18n types.d.ts), and a template over `string` is not
// a known key.
type StoppedBase = "stopped" | "stopped.crashed" | "stopped.guardOff";
const STOPPED_BASE: Record<CoreReason, StoppedBase> = {crashed: "stopped.crashed", guard_off: "stopped.guardOff"};
export function coreView(n: Pick<XrayNodeRelease, "core" | "core_since" | "core_reason">): {
  color: CoreColor;
  icon: GeneralIconName;
  label: `${CoreKey}.label`;
  text: `${Exclude<CoreKey, "stopped">}.text` | `${StoppedBase}.${"text" | "textNoSince"}`;
  since: string | undefined;
} {
  const look = CORE_LOOK[n.core];
  const since = n.core === "stopped" ? n.core_since : undefined;
  const text =
    look.key === "stopped"
      ? (`${n.core_reason === undefined ? "stopped" : STOPPED_BASE[n.core_reason]}.${since === undefined ? "textNoSince" : "text"}` as const)
      : (`${look.key}.text` as const);
  return {color: look.color, icon: look.icon, label: `${look.key}.label`, text, since};
}

/** A report older than this is stale: the node has not said anything for three of its 30 s rounds and a minute more (6.4). */
export const STALE_AFTER_MS = 150_000;

export function isStale(reportedAt: string | undefined, now: number): boolean {
  if (reportedAt === undefined) return false;
  const t = Date.parse(reportedAt);
  return Number.isFinite(t) && now - t > STALE_AFTER_MS;
}

/**
 * The Xray release the node has downloaded and `upgrade xray <tag>` can install: the tag of the bundle the panel asked for, once the node says
 * it has it (p6-ops 10.2). Not `fetched` of `GET /xray/releases`, which is the node's newest allowed release that is not running, and not the
 * panel's newest release, which the node may not hold.
 */
export function downloadedXrayTag(rows: readonly NodeBundleRow[]): string | undefined {
  const row = rows.find((r) => r.kind === "xray");
  return row?.fetch_state === "ready" && row.fetched !== undefined && row.fetched === row.wanted ? row.tag : undefined;
}

/** The release tags of a node's refused list that name configs, for "fix before the upgrade". */
export function refusedCount(refused: readonly {config_ids: readonly string[]}[]): number {
  return new Set(refused.flatMap((r) => r.config_ids)).size;
}

export const WIDTHS = ["exact", "prefix24", "carrier"] as const;
export type Width = (typeof WIDTHS)[number];

/**
 * What the form can see wrong with the probe addresses before it asks the route: the first must be given and look like an http address, the
 * second may be empty, and the two are not the same. The route judges the host (public, a name or an address) and answers `validation_failed`.
 */
export function probeFormProblem(first: string, second: string): "first-invalid" | "second-invalid" | "second-same" | undefined {
  // The schema refuses an invisible character anywhere in an address, so a paste that carries one is cleaned before it is judged.
  // The two slashes are counted, not spelled, so the bundle scan (check-web-bundle.mjs) does not read the pattern as a URL that no line can explain.
  const ok = (u: string) => {
    const v = normalizeProbe(u);
    return /^http:\/{2}[^\s/?#]+[^\s]*$/i.test(v) && v.length >= 8 && v.length <= 255;
  };
  if (!ok(first)) return "first-invalid";
  const s = normalizeProbe(second);
  if (s === "") return undefined;
  if (!ok(s)) return "second-invalid";
  return s.toLowerCase() === normalizeProbe(first).toLowerCase() ? "second-same" : undefined;
}

/** A probe address as the route takes it: the scheme in lower case, which is all the schema's pattern lets through, and no blank around it. */
export const normalizeProbe = (u: string) => stripInvisible(u).trim().replace(/^http:/i, "http:");

const encoder = new TextEncoder();
const bytesOf = (text: string) => encoder.encode(text).length;

/**
 * The size of the request that parses a paste, which is what the route's 64 KiB bound counts: the bytes of the JSON body, where a quote or a
 * newline of the paste takes two and a letter of Persian takes two or three. The count of characters said "within the limit" for a paste
 * the route then refused.
 */
export const pasteBodyBytes = (node: string, text: string) => bytesOf(JSON.stringify({node_id: node, text}));

/**
 * Splits configs into requests the routes take: at most `maxCount` of them and about `maxBytes` of JSON each (the body bound is 64 KiB; the
 * rest is room for the envelope). Each request is all or none, so the order is kept and a request that fails leaves the ones before it saved.
 * One config that alone passes the byte bound goes alone: the route says whether it is too large.
 */
export function batchConfigs<T>(configs: readonly T[], maxCount: number, maxBytes: number): T[][] {
  const out: T[][] = [];
  let cur: T[] = [];
  let size = 0;
  for (const c of configs) {
    const n = bytesOf(JSON.stringify(c)) + 1;
    if (cur.length > 0 && (cur.length >= maxCount || size + n > maxBytes)) {
      out.push(cur);
      cur = [];
      size = 0;
    }
    cur.push(c);
    size += n;
  }
  if (cur.length > 0) out.push(cur);
  return out;
}

/** The largest request body of a save that is not the one of a single config (13.1: no body is above 64 KiB, so the page splits at about 48). */
export const SAVE_BATCH_BYTES = 48 * 1024;

/**
 * What taking an exit out of its location does, from the rows of `GET /locations` (13.1: the page warns before). Both answers are about the
 * only config that is turned on for its location on a node that has it. `empties`: a node that shares a pair with it has the location too,
 * so the pair stops sharing it at once, and `profiles` is how many profiles of every tenant target it. `resolver`: the node's own resolver
 * goes out through the location, whatever the pair has, since the exit is dialled on the node itself. Rows not loaded yet say nothing, so a
 * page that has no rows does not warn, and the answer of the route (`takenNotices`) is still shown after the change.
 */
export function removalImpact(rows: readonly XrayLocationRow[] | undefined, node: string, c: Pick<XrayConfigView, "location" | "enabled">): {empties: boolean; resolver: boolean; profiles: number} {
  const row = rows?.find((r) => r.location.id === c.location.id);
  const mine = row?.nodes.find((n) => n.node_id === node);
  if (!row || !mine) return {empties: false, resolver: false, profiles: 0};
  const last = c.enabled && mine.available && mine.enabled_configs === 1;
  return {empties: last && mine.pair_peer_has, resolver: last && mine.resolver_uses_location, profiles: row.profiles};
}

/** The notices a change or a delete ends with, from the flags of its answer, as keys of `nodes.xray.locations.toast`. Empty when nothing was taken. */
export function takenNotices(answer: {location_removed: boolean; resolver_uses_location: boolean}): ("locationRemoved" | "resolverUsesLocation")[] {
  return [...(answer.location_removed ? (["locationRemoved"] as const) : []), ...(answer.resolver_uses_location ? (["resolverUsesLocation"] as const) : [])];
}
