import type {components} from "../../generated/admin";
import type {Page} from "./opsTypes.ts";

export type {Page};

// P6 catalogue (p6-catalog 15.1), the shapes of the admin routes under `/catalog`: the types of the generated `admin.d.ts` (the OpenAPI document of A1),
// named here for the pages. A field that a row may lack is optional and absent from the JSON, never `null` (the Go handlers write the generated
// structs with `omitempty`), so a page asks `=== undefined` or for truthiness. The constants below are the closed lists the pages and the mock share.
// The sample of a revision and the lists of 9.1 hold domain names: they are for an admin's eyes only (9.1 item 6) and never reach a tenant.

type S = components["schemas"];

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

export type VersionSummary = S["CatalogVersionSummary"];

/** A node and the catalogue version it reports (`Heartbeat.catalog_version`, 11.2). Absent: it has not reported one. */
export type NodeCatalog = S["CatalogNodeVersion"];

/** A source that can go back to its previous revision (6.5), with how many never-proxied names leave if it does (absent: the count is not known). */
export type RestoreSource = S["CatalogRestoreSource"];

export type CatalogStatus = S["CatalogStatus"];

export type LocalName = {fa: string; en: string};

export type SourceRow = S["CatalogSourceRow"];
export type RevisionRow = S["CatalogRevisionRow"];
export type RevisionDetail = S["CatalogRevisionDetail"];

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
export type VersionDetail = S["CatalogVersionDetail"];

export type FilterMode = S["CatalogFilterMode"];
export type FilterRow = S["CatalogFilterRow"];

export type ServiceFlag = S["CatalogServiceFlag"];
export const SERVICE_FLAGS: readonly ServiceFlag[] = ["dead", "registered_again", "name_unreviewed", "one_domain"];
export type ServiceState = "available" | "deprecated";

export type ServiceCategory = S["CatalogServiceCategory"];
export type ServiceRow = S["CatalogServiceRow"];

export type DomainKind = S["CatalogDomainKind"];
export type DomainOrigin = S["CatalogOrigin"];
export type DomainCheck = S["CatalogServiceDomain"]["check"];
export type ServiceDomain = S["CatalogServiceDomain"];

export type ServiceDetail = S["CatalogServiceDetail"];

export type ServiceList = S["CatalogServicePage"];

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
export type ListRow = S["CatalogListRow"];
export type ListEdit = S["CatalogListEdit"];

export type OverrideRow = S["CatalogOverrideRow"];

export type CategoryCoverage = S["CatalogCategoryCoverage"];
export type CoverageView = S["CatalogCoverage"];

export const GEOIP_KINDS = ["city", "country", "asn"] as const;
export type GeoipKind = (typeof GEOIP_KINDS)[number];
export type GeoipFile = S["CatalogGeoipFile"];
export type GeoipView = S["CatalogGeoip"];
export type GeoipLookup = S["CatalogGeoipLookup"];

export type CatalogRequestRow = S["CatalogRequestRow"];
export type Accepted = S["CatalogAccepted"];
