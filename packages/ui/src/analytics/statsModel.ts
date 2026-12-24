import type {AnalyticsTopItem, StatsScope, TopBy} from "@ctrlz/api-client/hooks/analytics.ts";

// The state of the Statistics page that is not a query (spec p5-analytics 8.5): the range, the profile, and the chips that Refine adds. No React
// here, so every rule is a plain test. Chips other than a domain live in the page's URL; a domain never does (8.1), so a link shows the page
// without it.

// ---- Range ------------------------------------------------------------------------------------------------------------------

export const RANGE_IDS = ["1h", "24h", "7d", "30d", "3m", "6m", "12m"] as const;
export type RangeId = (typeof RANGE_IDS)[number];
export type RangeChoice = RangeId | "custom";

const HOUR = 3600;
const DAY = 86_400;

/** `months` is what the aggregate retention must cover for the range to be offered; 0 for a range inside the raw log's days. */
export const RANGES: Record<RangeId, {seconds: number; months: number}> = {
  "1h": {seconds: HOUR, months: 0},
  "24h": {seconds: DAY, months: 0},
  "7d": {seconds: 7 * DAY, months: 0},
  "30d": {seconds: 30 * DAY, months: 1},
  // A month is 30 days here. 12 months is 365 days, inside the 366 the API allows.
  "3m": {seconds: 90 * DAY, months: 3},
  "6m": {seconds: 180 * DAY, months: 6},
  "12m": {seconds: 365 * DAY, months: 12},
};

/** The API takes at most 366 days. */
export const MAX_RANGE_SECONDS = 366 * DAY;

export const isRangeId = (value: unknown): value is RangeId => typeof value === "string" && (RANGE_IDS as readonly string[]).includes(value);

/** A range is offered while the aggregate retention (in months) covers it. Unknown retention offers every range: the server cuts what it cannot read. */
export const rangeDisabled = (id: RangeId, aggregateMonths: number | undefined): boolean => aggregateMonths !== undefined && RANGES[id].months > aggregateMonths;

/** The earliest instant (Unix seconds) the aggregate retention reaches, or `undefined` when it is not known. A month is 30 days, as above. */
export const retentionStart = (nowSec: number, aggregateMonths: number | undefined): number | undefined =>
  aggregateMonths === undefined ? undefined : nowSec - Math.min(aggregateMonths * 30 * DAY, MAX_RANGE_SECONDS);

export type Window = {from: number; to: number};

/** The window of a preset that ends at `nowSec`. */
export const presetWindow = (id: RangeId, nowSec: number): Window => ({from: nowSec - RANGES[id].seconds, to: nowSec});

/** Why a custom window cannot be asked for, or null: the end must be after the start, in the past, and the whole range at most 366 days. */
export function customProblem(w: Window, nowSec: number): "order" | "future" | "long" | null {
  if (!(w.to > w.from)) return "order";
  if (w.to > nowSec + 60) return "future";
  if (w.to - w.from > MAX_RANGE_SECONDS) return "long";
  return null;
}

// ---- Refine chips ------------------------------------------------------------------------------------------------------------

export const CHIP_KINDS = ["endpoint", "client", "category", "filter", "service", "rule", "domain", "source_country", "destination_country", "source_network", "destination_network"] as const;
export type ChipKind = (typeof CHIP_KINDS)[number];

/** `label` is the name the list showed when the chip was made. A chip made from a link has none until the page knows the name. */
export type Chip = {kind: ChipKind; value: string; label?: string; /** A client chip names its Endpoint. */ endpoint?: string};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RULE = /^[0-9a-f]{32}$/;
const COUNTRY = /^[A-Z]{2}$/;
/** A stored name is the escaped form (every byte outside a-z, 0-9, _ and - as a backslash and three digits), so it is longer than the DNS's 253
 * and holds backslashes; the pattern and the bound are the ones of the `domain` parameter of the API. */
const DOMAIN = /^[a-z0-9_.\\-]{1,1024}$/;
const digits = (max: number) => (value: string): boolean => /^\d{1,10}$/.test(value) && Number(value) <= max;

const VALID: Record<ChipKind, (value: string) => boolean> = {
  endpoint: (v) => UUID.test(v),
  client: (v) => UUID.test(v),
  category: digits(65535),
  filter: digits(65535),
  service: digits(4294967295),
  rule: (v) => RULE.test(v),
  domain: (v) => DOMAIN.test(v),
  source_country: (v) => COUNTRY.test(v),
  destination_country: (v) => COUNTRY.test(v),
  source_network: digits(4294967295),
  destination_network: digits(4294967295),
};

export const isChipValue = (kind: ChipKind, value: string): boolean => VALID[kind](value);

/** One value for each kind: refining by another Endpoint replaces the first, and a changed Endpoint drops the client that belonged to the old one. */
export function addChip(chips: readonly Chip[], chip: Chip): Chip[] {
  const kept = chips.filter((c) => c.kind !== chip.kind && !(chip.kind === "endpoint" && c.kind === "client"));
  return [...kept, chip];
}

/** Closing the Endpoint chip closes its client's too, because a client is only meaningful inside its Endpoint. */
export const removeChip = (chips: readonly Chip[], kind: ChipKind): Chip[] => chips.filter((c) => c.kind !== kind && !(kind === "endpoint" && c.kind === "client"));

export const chipOf = (chips: readonly Chip[], kind: ChipKind): Chip | undefined => chips.find((c) => c.kind === kind);

/**
 * The chip a row of a list makes, or null for a row that cannot refine (an "other" row, a value the API would refuse). Keys come as the
 * reader writes them: a filter, a service and a rule carry their kind in front (`filter:12`). A row marked deleted cannot refine by an
 * Endpoint, a client or a rule.
 */
export function refineOf(by: TopBy, item: AnalyticsTopItem): Chip | null {
  if (item.other || item.key === undefined || item.key === "") return null;
  // The history of an Endpoint, a client or a rule that no longer exists cannot be asked for by its id: the API answers 404 to every
  // widget of a page scoped to it (8.1), and Retry cannot help. The row still shows, with its deleted mark, but it cannot refine (C12-r2-1).
  if (item.deleted && (by === "endpoint" || by === "client" || by === "rule")) return null;
  const strip = (prefix: string): string => (item.key!.startsWith(prefix) ? item.key!.slice(prefix.length) : item.key!);
  const label = item.label || undefined;
  let chip: Chip | null = null;
  switch (by) {
    case "endpoint":
      chip = {kind: "endpoint", value: item.key, label};
      break;
    case "client":
      chip = item.endpoint_id ? {kind: "client", value: item.key, label, endpoint: item.endpoint_id} : null;
      break;
    case "category":
      chip = {kind: "category", value: item.key};
      break;
    case "filter":
      chip = {kind: "filter", value: strip("filter:"), label};
      break;
    case "service":
      chip = {kind: "service", value: strip("service:"), label};
      break;
    case "rule":
      chip = {kind: "rule", value: strip("rule:"), label};
      break;
    case "domain":
      chip = {kind: "domain", value: item.key};
      break;
    case "source_country":
    case "destination_country":
      chip = {kind: by, value: item.key.toUpperCase()};
      break;
    case "source_network":
    case "destination_network":
      chip = {kind: by, value: item.key, label: undefined};
      break;
  }
  return chip && isChipValue(chip.kind, chip.value) ? chip : null;
}

// ---- Scope -------------------------------------------------------------------------------------------------------------------

export type PageView = {window: Window; profile: string | null; chips: readonly Chip[]};

/** The scope of every widget of the page. A client without its Endpoint is dropped (the API takes `client_id` only with one `endpoint_id`). */
export function scopeOf(view: PageView): StatsScope {
  const value = (kind: ChipKind) => chipOf(view.chips, kind)?.value;
  const number = (kind: ChipKind) => {
    const v = value(kind);
    return v === undefined ? undefined : Number(v);
  };
  const endpoint = value("endpoint");
  return {
    from: view.window.from,
    to: view.window.to,
    ...(view.profile ? {profile: view.profile} : {}),
    ...(endpoint ? {endpoint} : {}),
    ...(endpoint && value("client") ? {client: value("client")} : {}),
    ...(number("category") !== undefined ? {category: number("category")} : {}),
    ...(number("filter") !== undefined ? {filter: number("filter")} : {}),
    ...(number("service") !== undefined ? {service: number("service")} : {}),
    ...(value("rule") ? {rule: value("rule")} : {}),
    ...(value("domain") ? {domain: value("domain")} : {}),
    ...(value("source_country") ? {sourceCountry: value("source_country")} : {}),
    ...(value("destination_country") ? {destinationCountry: value("destination_country")} : {}),
    ...(number("source_network") !== undefined ? {sourceAsn: number("source_network")} : {}),
    ...(number("destination_network") !== undefined ? {destinationAsn: number("destination_network")} : {}),
  };
}

// ---- URL ---------------------------------------------------------------------------------------------------------------------

/** The names of the page's own parameters. `ruleDialog` and the other dialog parameters are not ours and are never touched. */
export const URL_PARAMS = ["range", "from", "to", "profile", "endpoint", "client", "category", "filter", "service", "rule", "src", "dst", "srcnet", "dstnet"] as const;
const CHIP_PARAM: Partial<Record<ChipKind, (typeof URL_PARAMS)[number]>> = {
  endpoint: "endpoint",
  client: "client",
  category: "category",
  filter: "filter",
  service: "service",
  rule: "rule",
  source_country: "src",
  destination_country: "dst",
  source_network: "srcnet",
  destination_network: "dstnet",
};

export type UrlState = {range: RangeChoice; custom: Window | null; profile: string | null; chips: Chip[]};

/** What a link says. Anything that is not valid is left out, so a hand-made link cannot put a value in a request that the API would refuse. */
export function parseUrlState(params: {get(name: string): string | null}): UrlState {
  const rangeParam = params.get("range");
  let range: RangeChoice = isRangeId(rangeParam) ? rangeParam : "24h";
  let custom: Window | null = null;
  if (rangeParam === "custom") {
    const from = Number(params.get("from"));
    const to = Number(params.get("to"));
    if (Number.isInteger(from) && Number.isInteger(to) && from > 0 && to > from && to - from <= MAX_RANGE_SECONDS) {
      range = "custom";
      custom = {from, to};
    }
  }
  const profileParam = params.get("profile");
  const chips: Chip[] = [];
  for (const kind of CHIP_KINDS) {
    const name = CHIP_PARAM[kind];
    const value = name ? params.get(name) : null;
    if (!value || !isChipValue(kind, kind.endsWith("country") ? value.toUpperCase() : value)) continue;
    chips.push({kind, value: kind.endsWith("country") ? value.toUpperCase() : value});
  }
  // A client has no meaning without its Endpoint.
  const endpoint = chips.find((c) => c.kind === "endpoint");
  const kept = chips.filter((c) => c.kind !== "client" || endpoint).map((c) => (c.kind === "client" && endpoint ? {...c, endpoint: endpoint.value} : c));
  return {range, custom, profile: profileParam && UUID.test(profileParam) ? profileParam : null, chips: kept};
}

/** The parameters to write: a value, or null to remove one. Domain chips are not here. */
export function urlParamsOf(state: {range: RangeChoice; custom: Window | null; profile: string | null; chips: readonly Chip[]}): Record<(typeof URL_PARAMS)[number], string | null> {
  const out = Object.fromEntries(URL_PARAMS.map((p) => [p, null])) as Record<(typeof URL_PARAMS)[number], string | null>;
  // The default range is not written, so a plain link stays plain.
  if (state.range === "custom" && state.custom) {
    out.range = "custom";
    out.from = String(state.custom.from);
    out.to = String(state.custom.to);
  } else if (state.range !== "24h" && state.range !== "custom") {
    out.range = state.range;
  }
  out.profile = state.profile;
  for (const chip of state.chips) {
    const name = CHIP_PARAM[chip.kind];
    if (name) out[name] = chip.value;
  }
  return out;
}

/** The address with the page's own parameters set and the others (a dialog's) kept. */
export function hrefWithState(href: string, params: Record<string, string | null>): string {
  const url = new URL(href);
  for (const [name, value] of Object.entries(params)) {
    if (value === null) url.searchParams.delete(name);
    else url.searchParams.set(name, value);
  }
  return `${url.pathname}${url.search}${url.hash}`;
}
