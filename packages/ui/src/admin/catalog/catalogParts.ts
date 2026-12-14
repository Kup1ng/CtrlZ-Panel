import {DOMAIN_REFUSED_REASONS, PERSON_ONLY_SOURCES, type CatalogStatus, type DomainRefusedReason, type GateLine, type HoldReason, type LocalName, type NodeCatalog, type ServiceCreate, type SourceRow, type SourceState} from "@ctrlz/api-client/admin/hooks/catalogTypes.ts";
import {isApiError} from "@ctrlz/api-client/errors.ts";

import {cleanProse, stripInvisible} from "../../forms/invisible.ts";

// Pure rules of the catalogue pages (p6-catalog 16.1), kept apart from the components so that each can be tested. Nothing here reads a clock or a
// translation: a component passes in what it knows.

/** The tabs of the page (16.1), in order. `?tab=` holds the id; anything else is the status tab. */
export const CATALOG_TABS = ["status", "changes", "filters", "services", "lists", "geoip", "coverage"] as const;
export type CatalogTab = (typeof CATALOG_TABS)[number];

export function tabOf(value: string | null): CatalogTab {
  return (CATALOG_TABS as readonly string[]).includes(value ?? "") ? (value as CatalogTab) : "status";
}

type Look = {color: "success" | "danger" | "warning" | "default" | "accent"; icon: "check" | "warning" | "error" | "info"};

/** How a source's state reads on its chip. A held source and a stale one are both a warning: the catalogue is not wrong, it is waiting. */
export const SOURCE_LOOK: Record<SourceState, Look> = {
  ok: {color: "success", icon: "check"},
  failing: {color: "danger", icon: "error"},
  stale: {color: "warning", icon: "warning"},
  held: {color: "warning", icon: "warning"},
  off: {color: "default", icon: "info"},
};

/**
 * The words a source row needs, in the order of 16.1's states for the Filters tab: its state first, then "near its limit" when the accepted
 * revision is close to its age or size. An off source is never also near a limit, because nothing is being fetched for it.
 */
export function sourceBadges(row: Pick<SourceRow, "state" | "near_limit" | "enabled">): ("ok" | SourceState | "near_limit")[] {
  const out: ("ok" | SourceState | "near_limit")[] = [row.state];
  if (row.near_limit && row.enabled && row.state !== "off") out.push("near_limit");
  return out;
}

/** The reasons a revision waits (6.3), in the order a reader weighs them: what breaks the data first, the licence last. */
const REASON_ORDER: readonly HoldReason[] = ["base", "uncompared", "range", "size", "churn", "parse_rate", "coverage", "licence"];
export const sortReasons = (reasons: readonly HoldReason[]): HoldReason[] => [...reasons].sort((a, b) => REASON_ORDER.indexOf(a) - REASON_ORDER.indexOf(b));

/** The text of a name in a locale; Persian falls back to English and the other way round, so a row is never blank. */
export function localName(name: LocalName, locale: string): string {
  const own = locale === "fa" ? name.fa : name.en;
  return own.trim() !== "" ? own : locale === "fa" ? name.en : name.fa;
}

export type NodeLag = "current" | "behind" | "none";

/** A node's version against the current one (11.2): none reported, older than the current, or on it. A node newer than the current is on it. */
export function nodeLag(node: Pick<NodeCatalog, "catalog_version">, current: number | null): NodeLag {
  if (node.catalog_version === undefined) return "none";
  if (current === null) return "current";
  return node.catalog_version < current ? "behind" : "current";
}

export const behindCount = (status: Pick<CatalogStatus, "nodes" | "current">): number => status.nodes.filter((n) => nodeLag(n, status.current?.version ?? null) === "behind").length;

/** The sources of the last row of 6.5 return only by a person's request, which names the accepted revision it replaces. */
export const isPersonOnly = (source: string): boolean => (PERSON_ONLY_SOURCES as readonly string[]).includes(source);

export type GateLook = "pass" | "fail_stops" | "fail";
/** A failed line marked R stops a release (8.7); any other failed line is a note. */
export const gateLook = (line: Pick<GateLine, "required" | "passed">): GateLook => (line.passed ? "pass" : line.required ? "fail_stops" : "fail");

/** The reason that a `domain_refused` answer names in its first field, when it is one the page has words for. */
export function domainRefusedReason(error: unknown): DomainRefusedReason | null {
  if (!isApiError(error) || error.code !== "domain_refused") return null;
  const code = error.fields?.[0]?.code;
  return (DOMAIN_REFUSED_REASONS as readonly string[]).includes(code ?? "") ? (code as DomainRefusedReason) : null;
}

/** A pattern as the routes take it: without invisible characters (one pasted in would pass the trim and fail the route), trimmed, lower case, with no leading `*.` or `.` and no trailing dot. The server checks it again. */
export function cleanPattern(raw: string): string {
  return stripInvisible(raw).trim().toLowerCase().replace(/^\*?\./, "").replace(/\.$/, "");
}

/** `.ir` and the Iranian top-level domain `.ایران` (in its punycode form too): the names the never-proxied list covers by suffix (9.1). */
export function isIranianTld(pattern: string): boolean {
  const p = cleanPattern(pattern);
  return p.endsWith(".ir") || p.endsWith(".xn--mgba3a4f16a") || p.endsWith(".ایران");
}

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const SLUG_MAX = 48;
/** The longest service name the routes accept; the add and edit inputs and the checks all use this one number. */
export const NAME_MAX = 64;
const PERSIAN_LETTER = /[؀-ۿ]/;
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
/** The limit of 14 effective domains of a service (14, D31). */
export const DOMAINS_MAX = 14;

export type ServiceDraft = {
  slug: string;
  category: string;
  name_en: string;
  name_fa: string;
  /** One pattern a line. */
  domains: string;
  iranian: boolean;
  risk: boolean;
  /** Country codes separated by spaces or commas; empty for none. */
  regions: string;
  logo: string;
};

export const emptyDraft = (): ServiceDraft => ({slug: "", category: "", name_en: "", name_fa: "", domains: "", iranian: false, risk: false, regions: "", logo: ""});

export type DraftError = "slug" | "slug_long" | "category" | "name_en" | "name_fa" | "domains" | "domains_many" | "domain_invalid" | "regions";
export type DraftResult = {ok: true; body: ServiceCreate} | {ok: false; errors: Partial<Record<keyof ServiceDraft, DraftError>>};

export const parseLines = (text: string): string[] => {
  const seen = new Set<string>();
  for (const line of text.split(/[\n,]+/)) {
    const p = cleanPattern(line);
    if (p) seen.add(p);
  }
  return [...seen];
};

export const parseRegions = (text: string): string[] => [...new Set(text.split(/[\s,]+/).map((c) => c.trim().toUpperCase()).filter(Boolean))];

/** A name that is nothing once the invisible characters are gone: the form and the request must agree on it, so the field is marked before the round trip. */
export const isBlankName = (value: string) => cleanProse(value) === "";

/** A name the request would refuse for its length once the invisible characters are gone; the inputs stop at NAME_MAX, so this catches a paste. */
export const isLongName = (value: string) => cleanProse(value).length > NAME_MAX;

/**
 * The checks of 15.1's `POST /catalog/services` that the browser can make before the call: the slug, the two names (the Persian one needs a Persian
 * letter, 8.3), a category, one domain at least and 14 at most, and country codes of two capital letters. The routes decide everything else (a taken
 * slug, a refused domain, an Iranian name), so the page shows their answer and never guesses it.
 */
export function buildServiceCreate(d: ServiceDraft): DraftResult {
  const errors: Partial<Record<keyof ServiceDraft, DraftError>> = {};
  const slug = stripInvisible(d.slug).trim();
  if (!SLUG_RE.test(slug)) errors.slug = "slug";
  else if (slug.length > SLUG_MAX) errors.slug = "slug_long";
  if (d.category === "") errors.category = "category";
  // cleanProse keeps the half-space a Persian name needs and drops every other invisible character and line break.
  const en = cleanProse(d.name_en);
  const fa = cleanProse(d.name_fa);
  if (en === "" || en.length > NAME_MAX) errors.name_en = "name_en";
  if (fa === "" || fa.length > NAME_MAX || !PERSIAN_LETTER.test(fa)) errors.name_fa = "name_fa";
  const domains = parseLines(d.domains);
  if (domains.length === 0) errors.domains = "domains";
  else if (domains.length > DOMAINS_MAX) errors.domains = "domains_many";
  else if (domains.some((p) => !HOST_RE.test(p))) errors.domains = "domain_invalid";
  const regions = parseRegions(d.regions);
  const logo = stripInvisible(d.logo).trim();
  if (regions.some((c) => !/^[A-Z]{2}$/.test(c))) errors.regions = "regions";
  if (Object.keys(errors).length > 0) return {ok: false, errors};
  return {
    ok: true,
    body: {
      slug,
      category: d.category,
      name_en: en,
      name_fa: fa,
      domains: domains.map((pattern) => ({pattern, kind: "domain" as const})),
      iranian: d.iranian,
      risk: d.risk,
      ...(regions.length > 0 ? {allowed_regions: regions} : {}),
      ...(logo ? {logo} : {}),
    },
  };
}

/** `?dialog=service.<slug>` opens the panel of one service; the slug has the shape of a slug or nothing opens. */
export const serviceDialogValue = (slug: string): string => `service.${slug}`;
export function serviceOfDialog(value: string | null): string | null {
  if (!value?.startsWith("service.")) return null;
  const slug = value.slice("service.".length);
  return SLUG_RE.test(slug) && slug.length <= SLUG_MAX ? slug : null;
}
