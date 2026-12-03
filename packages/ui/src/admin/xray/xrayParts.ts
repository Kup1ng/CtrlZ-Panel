import type {XrayCandidate, XrayConfigView, XrayLocation} from "@ctrlz/api-client/admin/hooks/xray.ts";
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
    const city = draft.city.trim();
    return city === "" ? {country_code: country} : {country_code: country, city};
  }
  return {label: draft.label.trim()};
}

/** Whether a draft names a location: a country of two letters, or a label. The server judges the country against ISO 3166. */
export function locationDraftError(draft: LocationDraft): "country" | "label" | "city" | undefined {
  const country = draft.country.trim();
  if (country !== "") return /^[A-Za-z]{2}$/.test(country) ? (draft.city.trim().length > CITY_MAX ? "city" : undefined) : "country";
  const label = draft.label.trim();
  return label === "" || label.length > CITY_MAX ? "label" : undefined;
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

/** A report older than this is stale: the node has not said anything for three of its 30 s rounds and a minute more (6.4). */
export const STALE_AFTER_MS = 150_000;

export function isStale(reportedAt: string | undefined, now: number): boolean {
  if (reportedAt === undefined) return false;
  const t = Date.parse(reportedAt);
  return Number.isFinite(t) && now - t > STALE_AFTER_MS;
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
  const ok = (u: string) => /^http:\/\/[^\s/?#]+[^\s]*$/i.test(u.trim()) && u.trim().length >= 8 && u.trim().length <= 255;
  if (!ok(first)) return "first-invalid";
  const s = second.trim();
  if (s === "") return undefined;
  if (!ok(s)) return "second-invalid";
  return s.toLowerCase() === first.trim().toLowerCase() ? "second-same" : undefined;
}
