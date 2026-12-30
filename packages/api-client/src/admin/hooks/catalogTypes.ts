import type {components} from "../../generated/admin";
import type {Page} from "./opsTypes.ts";

export type {Page};

// P6 catalogue (p6-catalog 15.1), the shapes of the admin routes under `/catalog`: the types of the generated `admin.d.ts` (the OpenAPI document of A1),
// named here for the pages. A field the OpenAPI document marks `x-omitempty: false` is written by the route as `null` when it has no value, and
// `openapi-typescript` shows it only as optional (it is not in `required`). `Wire` below says so in the type, so that a page that tests it with
// `=== undefined` does not compile: ask `== null`, `?? x` or for truthiness. The constants below are the closed lists the pages and the mock share.
// The sample of a revision and the lists of 9.1 hold domain names: they are for an admin's eyes only (9.1 item 6) and never reach a tenant.

type S = components["schemas"];

/** The keys `K` of a generated read type that the route sends as `null` when empty (`x-omitempty: false`): optional, and `null` is a value. */
type Wire<T, K extends keyof T> = Omit<T, K> & {[P in K]?: Exclude<T[P], undefined> | null};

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

export type VersionSummary = Wire<S["CatalogVersionSummary"], "built_at" | "released_at">;

/** A node and the catalogue version it reports (`Heartbeat.catalog_version`, 11.2). `null`: it has not reported one. */
export type NodeCatalog = Wire<S["CatalogNodeVersion"], "catalog_version">;

/** A source that can go back to its previous revision (6.5), with how many never-proxied names leave if it does (`null`: the count is not known). */
export type RestoreSource = Wire<S["CatalogRestoreSource"], "leaves">;

export type CatalogStatus = Omit<Wire<S["CatalogStatus"], "current" | "previous" | "failed" | "restore_owed">, "current" | "previous" | "restore_sources" | "nodes"> & {
  current?: VersionSummary | null;
  previous?: VersionSummary | null;
  restore_sources: RestoreSource[];
  nodes: NodeCatalog[];
};

export type LocalName = {fa: string; en: string};

export type SourceRow = Wire<S["CatalogSourceRow"], "last_checked_at" | "last_success_at" | "last_error" | "accepted_entries" | "held_revision_id">;
export type RevisionRow = Wire<S["CatalogRevisionRow"], "upstream_version" | "upstream_time" | "decided_at">;
export type RevisionDetail = Wire<S["CatalogRevisionDetail"], "upstream_version" | "upstream_time" | "decided_at" | "never_proxied_leaving" | "never_proxied_lacking" | "added_count" | "removed_count" | "accepted_counts">;

/** A line of the gate (8.7). `required` is the mark R: it stops a release. */
export type GateLine = S["CatalogGateLine"];

/**
 * A service whose import kept its previous rows (8.2 item 5). `reason` is `churn` (the import changed more than 30%: the admin can take the new
 * rows) or `limit` (the new rows would take the service over 14 domains, or all services over their limit: they cannot be taken). An absent
 * `reason` reads as `churn`.
 */
export type KeptService = S["CatalogKeptService"];

/** Whether the admin can take the new rows of a kept service (8.2 item 5: the over-limit ones cannot be taken). */
export const canTakeRows = (k: KeptService): boolean => k.reason !== "limit";

export type VersionReport = S["CatalogVersionReport"];
/** The generated detail is the summary plus the report; the summary here carries the null of `built_at` and `released_at`, so the detail is rebuilt on it. */
export type VersionDetail = VersionSummary & {report: VersionReport};

export type FilterMode = S["CatalogFilterMode"];
export type FilterRow = S["CatalogFilterRow"];

export type ServiceFlag = S["CatalogServiceFlag"];
export const SERVICE_FLAGS: readonly ServiceFlag[] = ["dead", "registered_again", "name_unreviewed", "one_domain"];
export type ServiceState = "available" | "deprecated";

export type ServiceCategory = S["CatalogServiceCategory"];
export type ServiceRow = Wire<S["CatalogServiceRow"], "logo">;

export type DomainKind = S["CatalogDomainKind"];
export type DomainOrigin = S["CatalogOrigin"];
export type DomainCheck = S["CatalogServiceDomain"]["check"];
export type ServiceDomain = Wire<S["CatalogServiceDomain"], "checked_at" | "dead_since" | "reregistered_at">;

export type ServiceDetail = Omit<Wire<S["CatalogServiceDetail"], "logo" | "allowed_regions">, "domains"> & {domains: ServiceDomain[]};

export type ServiceList = Omit<S["CatalogServicePage"], "items"> & {items: ServiceRow[]};

export type ServiceCreate = S["CatalogServiceCreate"];
/**
 * A change of a service. A field left out is unchanged. The route has no way to clear a logo (the field is a slug of at least one letter) and
 * clears the regions with an empty list.
 */
export type ServicePatch = S["CatalogServicePatch"];
export type DomainEdit = S["CatalogDomainEdit"];

/** The reasons a domain is refused (15.1, `domain_refused`): the first field of the error names one. */
export const DOMAIN_REFUSED_REASONS = ["denylist", "public_suffix", "other_service", "limit"] as const;
export type DomainRefusedReason = (typeof DOMAIN_REFUSED_REASONS)[number];

/** The three lists an admin edits (9.1, 9.2, 8.2). */
export const LIST_NAMES = ["protected", "no-redirect", "infra-denylist"] as const;
export type ListName = (typeof LIST_NAMES)[number];
export type ListRow = Wire<S["CatalogListRow"], "scope">;
export type ListEdit = S["CatalogListEdit"];

export type OverrideRow = S["CatalogOverrideRow"];

export type CategoryCoverage = S["CatalogCategoryCoverage"];
export type CoverageView = Wire<S["CatalogCoverage"], "version">;

export const GEOIP_KINDS = ["city", "country", "asn"] as const;
export type GeoipKind = (typeof GEOIP_KINDS)[number];
export type GeoipFile = S["CatalogGeoipFile"];
export type GeoipView = Wire<S["CatalogGeoip"], "next_try_at">;
export type GeoipLookup = Wire<S["CatalogGeoipLookup"], "country" | "city" | "asn" | "network">;

export type CatalogRequestRow = Wire<S["CatalogRequestRow"], "error">;
export type Accepted = S["CatalogAccepted"];
