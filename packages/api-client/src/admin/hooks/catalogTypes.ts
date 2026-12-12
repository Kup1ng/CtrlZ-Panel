import type {Page} from "./opsTypes.ts";

export type {Page};

// P6 catalogue (p6-catalog 15.1), the shapes of the admin routes under `/catalog`. A1 builds the routes and the generated `admin.d.ts` holds none
// of them yet, so the shapes are written here by hand from the table of 15.1, the columns of 3.2 and the pages of 16.1, and the one seam that
// reads them is `catalogCalls` in `catalog.ts`. Where the spec names a route and not the fields of its answer, the fields below are the ones the
// pages need; A1 confirms or renames them, and the pages change only where a name does. No type here holds a key, a token or a tenant field.
// The sample of a revision and the lists of 9.1 hold domain names: they are for an admin's eyes only (9.1 item 6) and never reach a tenant.

/** The three classes that own a catalogue source (OPS 6.1). */
export const CATALOG_CLASSES = ["filters", "services", "geoip"] as const;
export type CatalogClass = (typeof CATALOG_CLASSES)[number];

/** `catalog_sources.state` (3.2 item 1). */
export const SOURCE_STATES = ["ok", "failing", "stale", "held", "off"] as const;
export type SourceState = (typeof SOURCE_STATES)[number];

/** `catalog_revisions.state` (3.2 item 2). */
export const REVISION_STATES = ["accepted", "previous", "held", "rejected"] as const;
export type RevisionState = (typeof REVISION_STATES)[number];

/** Why a revision waits (3.2 item 2, 6.3): every one that applies is listed. */
export const HOLD_REASONS = ["size", "churn", "parse_rate", "range", "licence", "uncompared", "coverage", "base"] as const;
export type HoldReason = (typeof HOLD_REASONS)[number];

/** `catalog_versions.trigger` (3.2 item 3). */
export const VERSION_TRIGGERS = ["schedule", "admin", "bundle", "fixture", "restore"] as const;
export type VersionTrigger = (typeof VERSION_TRIGGERS)[number];

/** `catalog_versions.state`: the states a person can read (P4 6.4, 6.5 and 3.2 item 3). */
export const VERSION_STATES = ["staged", "current", "previous", "retired", "failed"] as const;
export type VersionState = (typeof VERSION_STATES)[number];

/** `catalog_requests.kind` and `.state` (3.2 item 9). */
export const REQUEST_STATES = ["queued", "running", "done", "failed"] as const;
export type RequestState = (typeof REQUEST_STATES)[number];

/** The sources whose loss can take never-proxied names with it (6.5, last row): a revision of these goes back only by a person's request. */
export const PERSON_ONLY_SOURCES = ["base", "bootmortis", "geosite/category-ir"] as const;

export type VersionSummary = {
  version: number;
  trigger: VersionTrigger;
  state: VersionState;
  built_at: string;
  released_at: string | null;
  build_ms: number;
  /** What the version changed against the one before it, as counts (a name never appears here). */
  changes: {filter_entries_delta: number; services_delta: number; never_proxied_added: number; never_proxied_removed: number; sources_changed: string[]};
};

/** A node and the catalogue version it reports (`Heartbeat.catalog_version`, 11.2). `null`: it has not reported one. */
export type NodeCatalog = {id: string; name: string; catalog_version: number | null};

/** A source that can go back to its previous revision (6.5), with how many never-proxied names leave if it does (null: the count is not known). */
export type RestoreSource = {source: string; replaces: string; leaves: number | null; person_only: boolean};

export type CatalogStatus = {
  current: VersionSummary | null;
  previous: VersionSummary | null;
  /** A `rebuild`, `restore` or `accept` request waits or runs (6.1). */
  building: boolean;
  /** The newest version that failed to build or to release, or null (6.4). */
  failed: {version: number; error: string; at: string} | null;
  held_count: number;
  /** After a compensation swap (6.5): the never-proxied names that the swapped set lacks, from the failed version's report. */
  restore_owed: {never_proxied_missing: number} | null;
  restore_sources: RestoreSource[];
  nodes: NodeCatalog[];
};

export type LocalName = {fa: string; en: string};

export type SourceRow = {
  id: string;
  class: CatalogClass;
  /** The filter or service group the source feeds, in words, for the list. */
  feeds: string[];
  enabled: boolean;
  /** `base` cannot be switched off (`source_required`). */
  required: boolean;
  state: SourceState;
  failures: number;
  last_checked_at: string | null;
  last_success_at: string | null;
  /** A code of OPS 6.6, a reason of 6.3, or `empty`. */
  last_error: string | null;
  licence: string;
  max_age_hours: number;
  /** The accepted revision's age is past 80% of `max_age_hours`, or a New Domains mode is above 80% of its `max` (5.1, 7 item 3). */
  near_limit: boolean;
  accepted_entries: number | null;
  held_revision_id: string | null;
  rejected_count: number;
};

export type RevisionRow = {
  id: string;
  source_id: string;
  state: RevisionState;
  upstream_version: string | null;
  upstream_time: string | null;
  bytes: number;
  counts: {entries: number; modes?: Record<string, number>};
  origin: "online" | "bundle";
  reasons: HoldReason[];
  fetched_at: string;
  decided_at: string | null;
  /** A person decided it (`decided_by` is set), which changes how 9.1 item 4 keeps the rows. */
  decided_by_person: boolean;
};

export type RevisionDetail = RevisionRow & {
  /** At most 100 added and 100 removed names (6.3). Admin only. */
  sample: {added: string[]; removed: string[]};
  added_count: number;
  removed_count: number;
  /** The never-proxied rows that leave if this one is accepted (the Iranian-list sources, 6.3 `uncompared` and 9.1). */
  never_proxied_leaving: number | null;
  licence_text: string;
  /** The accepted revision's text, beside this one, when the reason is `licence`. */
  accepted_licence_text: string | null;
  accepted_counts: {entries: number} | null;
};

/** A line of the gate (8.7). `required` is the mark R: it stops a release. */
export type GateLine = {id: string; required: boolean; passed: boolean; count?: number};

/**
 * A service whose import kept its previous rows (8.2 item 5). `reason` is `churn` (the import changed more than 30%: the admin can take the new
 * rows) or `limit` (the new rows would take the service over 14 domains, or all services over their limit: they cannot be taken). An absent
 * `reason` reads as `churn`. A1 builds the field or renames it, and the page changes with it (the shapes A0 invented, see the header).
 */
export type KeptService = {slug: string; added: number; removed: number; added_sample: string[]; removed_sample: string[]; rows_sha256: string; reason?: "churn" | "limit"};

/** Whether the admin can take the new rows of a kept service (8.2 item 5: the over-limit ones cannot be taken). */
export const canTakeRows = (k: KeptService): boolean => k.reason !== "limit";

export type VersionReport = {
  gate: GateLine[];
  kept_services: KeptService[];
  /** Drops by rule, as counts. */
  drops: Record<string, number>;
  truncated?: boolean;
};

export type VersionDetail = VersionSummary & {report: VersionReport};

export type FilterMode = {id: string; entries: number; state: "ok" | "unavailable" | "stale"; sources: string[]};
export type FilterRow = {slug: string; name: LocalName; category: string; modes: FilterMode[]};

export type ServiceFlag = "dead" | "registered_again" | "name_unreviewed" | "one_domain";
export const SERVICE_FLAGS: readonly ServiceFlag[] = ["dead", "registered_again", "name_unreviewed", "one_domain"];
export type ServiceState = "available" | "deprecated";

export type ServiceCategory = {id: string; name_fa: string; name_en: string};
export type ServiceRow = {
  slug: string;
  category_id: string;
  name_en: string;
  name_fa: string;
  logo: string | null;
  state: ServiceState;
  iranian: boolean;
  origin: "base" | "admin";
  flags: ServiceFlag[];
  domain_count: number;
};

export type DomainKind = "domain" | "full";
export type DomainOrigin = "base" | "import" | "admin";
export type DomainCheck = "unknown" | "alive" | "dead";
export type ServiceDomain = {pattern: string; kind: DomainKind; origin: DomainOrigin; check: DomainCheck; checked_at: string | null; dead_since: string | null; reregistered_at: string | null};

export type ServiceDetail = Omit<ServiceRow, "domain_count"> & {
  wire_id: number;
  name_fa_reviewed: boolean;
  /** `catalog_service.risk_flag`. */
  risk: boolean;
  /** Country codes the service is limited to, or null for none (`allowed_regions`). */
  allowed_regions: string[] | null;
  single_reviewed: boolean;
  domains: ServiceDomain[];
};

export type ServiceList = Page<ServiceRow> & {categories: ServiceCategory[]; total?: number};

export type ServiceCreate = {slug: string; category: string; name_en: string; name_fa: string; domains: {pattern: string; kind: DomainKind}[]; iranian: boolean; risk: boolean; allowed_regions: string[] | null; logo?: string | null};
export type ServicePatch = Partial<Pick<ServiceCreate, "category" | "name_en" | "name_fa" | "iranian" | "risk" | "allowed_regions" | "logo">> & {state?: ServiceState; name_fa_reviewed?: boolean};
export type DomainEdit = {add?: {pattern: string; kind: DomainKind}[]; remove?: string[]};

/** The reasons a domain is refused (15.1, `domain_refused`): the first field of the error names one. */
export const DOMAIN_REFUSED_REASONS = ["denylist", "public_suffix", "other_service", "parent", "limit"] as const;
export type DomainRefusedReason = (typeof DOMAIN_REFUSED_REASONS)[number];

/** The three lists an admin edits (9.1, 9.2, 8.2). */
export const LIST_NAMES = ["protected", "no-redirect", "infra-denylist"] as const;
export type ListName = (typeof LIST_NAMES)[number];
export type ListRow = {pattern: string; scope: "domain" | "host" | null; origin: DomainOrigin; flags: string[]};
export type ListEdit = {add?: {pattern: string; scope?: "domain" | "host"; note: string}[]; remove?: {pattern: string; note: string}[]};

export type OverrideRow = {
  id: string;
  target: "service" | "service_domain" | "alias" | "protected" | "no_redirect" | "infra_denylist";
  key: string;
  op: "add" | "remove" | "set";
  note: string;
  created_at: string;
};

export type CategoryCoverage = {id: string; services: number; one_domain: number; iranian: number};
export type CoverageView = {
  version: number | null;
  gate: GateLine[];
  categories: CategoryCoverage[];
  iranian: {slug: string; name_fa: string; name_en: string; domains: number}[];
  one_domain: {slug: string; single_reviewed: boolean}[];
};

export const GEOIP_KINDS = ["city", "country", "asn"] as const;
export type GeoipKind = (typeof GEOIP_KINDS)[number];
export type GeoipFile = {kind: GeoipKind; version: string; built_at: string; size_bytes: number; active: boolean};
export type GeoipView = {files: GeoipFile[]; next_try_at: string | null};
export type GeoipLookup = {addr: string; country: string | null; city: string | null; asn: number | null; network: string | null};

export type CatalogRequestRow = {id: string; kind: string; state: RequestState; error: string | null};
export type Accepted = {request_id: string};
