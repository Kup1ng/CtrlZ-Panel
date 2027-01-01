import type {
  CatalogStatus,
  CoverageView,
  FilterRow,
  GeoipView,
  KeptService,
  ListName,
  ListRow,
  OverrideRow,
  RevisionDetail,
  RevisionRow,
  ServiceCategory,
  ServiceDetail,
  ServiceDomain,
  SourceRow,
  VersionDetail,
  VersionSummary,
} from "../admin/hooks/catalogTypes.ts";
import {DAY, iso} from "./opsFixtures.ts";

// Typed fixtures of the P6 catalogue routes (p6-catalog 15.1), for the mock of `catalogMock.ts`, the e2e specs and the unit tests. Times are offsets
// from a `now` the caller can fix. Every domain is a documentation name (example.com, example.ir) and no brand's: the pages show names, and a fixture
// is never a list that could be taken for data. Slugs of sources are those of the registry (`internal/catalog/source/sources.yaml`).

const HOUR = 3_600_000;
let counter = 0;
const uuid = () => `00000000-0000-4000-8000-${String(900_000 + ++counter).padStart(12, "0")}`;

export const CATEGORY_FIXTURES: ServiceCategory[] = [
  {id: "audio", name_en: "Audio", name_fa: "صوتی"},
  {id: "finance", name_en: "Finance", name_fa: "مالی"},
  {id: "social", name_en: "Social", name_fa: "اجتماعی و پیام‌رسان"},
  {id: "tools", name_en: "Tools", name_fa: "ابزارها"},
  {id: "video", name_en: "Video", name_fa: "ویدیو"},
];

/** The logo slugs the mock knows (`logo_unknown` otherwise). */
export const LOGO_SLUGS = ["example-music", "example-video", "example-chat"] as const;

export function sourceFixture(id: string, over: Partial<SourceRow> = {}, now = Date.now()): SourceRow {
  return {
    id,
    class: "filters",
    feeds: [],
    enabled: true,
    required: false,
    state: "ok",
    failures: 0,
    last_checked_at: iso(now, -2 * HOUR),
    last_success_at: iso(now, -2 * HOUR),
    last_error: null,
    licence: "GPL-3.0",
    max_age_hours: 72,
    near_limit: false,
    accepted_entries: 120_000,
    held_revision_id: null,
    rejected_count: 0,
    ...over,
  };
}

export const HELD_REVISION_ID = "00000000-0000-4000-8000-000000000a01";
export const HELD_LICENCE_REVISION_ID = "00000000-0000-4000-8000-000000000a02";

export function sourcesFixture(now = Date.now()): SourceRow[] {
  return [
    sourceFixture("base", {class: "services", required: true, licence: "MIT", feeds: ["services"], max_age_hours: 24 * 30, accepted_entries: 1016}, now),
    sourceFixture("geosite", {class: "services", licence: "MIT", feeds: ["services"], max_age_hours: 72, accepted_entries: 1_240_000, held_revision_id: HELD_LICENCE_REVISION_ID, state: "held"}, now),
    sourceFixture("hagezi/pro", {feeds: ["ads"], accepted_entries: 220_000}, now),
    sourceFixture("hagezi-nrd", {feeds: ["new-domains"], near_limit: true, accepted_entries: 9_100_000, licence: "GPL-3.0", max_age_hours: 72}, now),
    sourceFixture("oisd/big", {feeds: ["ads"], state: "failing", failures: 3, last_error: "unreachable", last_success_at: iso(now, -2 * DAY), licence: "GPL-3.0"}, now),
    sourceFixture("phishing-database", {feeds: ["malware"], state: "stale", last_success_at: iso(now, -9 * DAY), licence: "MIT", accepted_entries: 80_000, max_age_hours: 168}, now),
    sourceFixture("shadowwhisperer/ai", {feeds: ["ai"], enabled: false, state: "off", licence: "MIT", accepted_entries: 900}, now),
    sourceFixture("bootmortis", {class: "services", feeds: ["never-proxied"], state: "held", held_revision_id: HELD_REVISION_ID, rejected_count: 1, licence: "MIT", accepted_entries: 61_000, max_age_hours: 24 * 14}, now),
    sourceFixture("dbip", {class: "geoip", feeds: ["geoip"], licence: "CC-BY-4.0", max_age_hours: 24 * 45, accepted_entries: 3}, now),
  ];
}

export function revisionFixture(source: string, over: Partial<RevisionRow> = {}, now = Date.now()): RevisionRow {
  return {
    id: uuid(),
    source_id: source,
    state: "accepted",
    upstream_version: "2026-12-07",
    upstream_time: iso(now, -DAY),
    bytes: 4_200_000,
    counts: {entries: 120_000},
    origin: "online",
    reasons: [],
    fetched_at: iso(now, -2 * HOUR),
    decided_at: null,
    decided_by_person: false,
    ...over,
  };
}

export function revisionDetailFixture(row: RevisionRow, over: Partial<RevisionDetail> = {}): RevisionDetail {
  return {
    ...row,
    sample: {added: ["new-one.example.com", "new-two.example.com", "new-three.example.net"], removed: ["old-one.example.org", "old-two.example.ir"]},
    added_count: 9_400,
    removed_count: 1_100,
    never_proxied_leaving: null,
    never_proxied_lacking: null,
    licence_text: "MIT License. Permission is hereby granted, free of charge, to any person obtaining a copy of this software.",
    accepted_counts: {entries: row.counts.entries},
    ...over,
  };
}

export function revisionsFixture(now = Date.now()): RevisionRow[] {
  return [
    revisionFixture("bootmortis", {id: HELD_REVISION_ID, state: "held", reasons: ["size", "uncompared"], counts: {entries: 38_000}, upstream_version: "2026-12-08"}, now),
    revisionFixture("bootmortis", {state: "accepted", counts: {entries: 61_000}, upstream_version: "2026-11-24", fetched_at: iso(now, -14 * DAY), decided_at: iso(now, -14 * DAY), decided_by_person: true}, now),
    revisionFixture("bootmortis", {state: "rejected", reasons: ["churn"], counts: {entries: 20_000}, upstream_version: "2026-11-10", fetched_at: iso(now, -28 * DAY)}, now),
    revisionFixture("geosite", {id: HELD_LICENCE_REVISION_ID, state: "held", reasons: ["licence"], counts: {entries: 1_250_000}, upstream_version: "2026-12-08"}, now),
    revisionFixture("geosite", {state: "accepted", counts: {entries: 1_240_000}, upstream_version: "2026-12-01", fetched_at: iso(now, -8 * DAY)}, now),
  ];
}

export function revisionDetailsFixture(rows: RevisionRow[]): Record<string, RevisionDetail> {
  const out: Record<string, RevisionDetail> = {};
  for (const row of rows) {
    // An `uncompared` hold of bootmortis (p6-catalog 6.8): the accepted revision's files are gone, so no sample and no count of names added or removed
    // (null, never 0), and the number the person needs is how many never-proxied rows an accept takes away.
    if (row.id === HELD_REVISION_ID) {
      out[row.id] = revisionDetailFixture(row, {sample: {added: [], removed: []}, never_proxied_leaving: 23_000, never_proxied_lacking: 1_800, added_count: null, removed_count: null, accepted_counts: {entries: 61_000}});
    } else if (row.id === HELD_LICENCE_REVISION_ID) {
      out[row.id] = revisionDetailFixture(row, {licence_text: "Licence text, new wording: use is allowed for non-commercial purposes only.", accepted_licence_text: "MIT License. Permission is hereby granted, free of charge.", accepted_counts: {entries: 1_240_000}});
    } else out[row.id] = revisionDetailFixture(row);
  }
  return out;
}

export function versionFixture(version: number, over: Partial<VersionSummary> = {}, now = Date.now()): VersionSummary {
  return {
    version,
    trigger: "schedule",
    state: "current",
    built_at: iso(now, -3 * HOUR),
    released_at: iso(now, -3 * HOUR + 180_000),
    build_ms: 172_000,
    changes: {filter_entries_delta: 4_200, services_delta: 2, never_proxied_added: 310, never_proxied_removed: 40, sources_changed: ["hagezi/pro", "geosite"]},
    ...over,
  };
}

export const KEPT_FIXTURE: KeptService[] = [
  {slug: "example-music", added: 120, removed: 4, added_sample: ["a.example-music.com", "b.example-music.com"], removed_sample: ["old.example-music.com"], rows_sha256: "a".repeat(64)},
  {slug: "example-video", added: 2, removed: 80, added_sample: [], removed_sample: ["cdn1.example-video.net", "cdn2.example-video.net"], rows_sha256: "b".repeat(64)},
  // Over its limit of 14 domains: the new rows cannot be taken (8.2 item 5).
  {slug: "example-chat", added: 3, removed: 0, added_sample: ["x.example-chat.com"], removed_sample: [], rows_sha256: "c".repeat(64), reason: "limit"},
];

export function versionDetailFixture(v: VersionSummary, over: Partial<VersionDetail["report"]> = {}): VersionDetail {
  return {
    ...v,
    report: {
      gate: [
        {id: "S1", required: true, passed: true},
        {id: "S3", required: true, passed: true},
        {id: "S4", required: true, passed: true},
        {id: "S5", required: true, passed: true},
        {id: "S7", required: false, passed: false, count: 3},
        {id: "S8", required: true, passed: true},
        {id: "S10", required: false, passed: true, count: 12},
        {id: "S11", required: true, passed: true},
      ],
      kept_services: KEPT_FIXTURE,
      drops: {protected: 120, sentinel: 4, public_suffix: 31},
      ...over,
    },
  };
}

export function statusFixture(now = Date.now(), over: Partial<CatalogStatus> = {}): CatalogStatus {
  return {
    current: versionFixture(1_765_000_000, {}, now),
    previous: versionFixture(1_764_900_000, {state: "previous", built_at: iso(now, -27 * HOUR), released_at: iso(now, -27 * HOUR + 180_000)}, now),
    building: false,
    failed: null,
    held_count: 2,
    restore_owed: null,
    pair_sources: ["hagezi/pro"],
    // Only what a person returns one at a time, as the server lists it.
    restore_sources: [
      {source: "base", replaces: "00000000-0000-4000-8000-000000000b01", leaves: null, person_only: true},
      {source: "bootmortis", replaces: "00000000-0000-4000-8000-000000000b02", leaves: 23_000, person_only: true},
    ],
    nodes: [
      {id: "00000000-0000-4000-8000-000000000c01", name: "tehran-1", catalog_version: 1_765_000_000},
      {id: "00000000-0000-4000-8000-000000000c02", name: "tehran-2", catalog_version: 1_764_900_000},
      {id: "00000000-0000-4000-8000-000000000c03", name: "shiraz-1", catalog_version: null},
    ],
    ...over,
  };
}

export function filtersFixture(): FilterRow[] {
  return [
    {
      slug: "ads",
      name: {fa: "تبلیغات و ردیاب", en: "Ads and trackers"},
      category: "native",
      modes: [
        {id: "relaxed", entries: 90_000, state: "ok", sources: ["hagezi/pro"]},
        {id: "balanced", entries: 220_000, state: "ok", sources: ["hagezi/pro", "oisd/big"]},
      ],
    },
    {slug: "malware", name: {fa: "بدافزار", en: "Malware"}, category: "native", modes: [{id: "standard", entries: 80_000, state: "stale", sources: ["phishing-database"]}]},
    {
      slug: "new-domains",
      name: {fa: "دامنه‌های تازه", en: "New domains"},
      category: "native",
      modes: [
        {id: "last_week", entries: 1_300_000, state: "ok", sources: ["hagezi-nrd"]},
        {id: "last_month", entries: 9_100_000, state: "unavailable", sources: ["hagezi-nrd"]},
      ],
    },
    {slug: "ai", name: {fa: "هوش مصنوعی", en: "AI"}, category: "third_party", modes: [{id: "standard", entries: 900, state: "unavailable", sources: ["shadowwhisperer/ai"]}]},
  ];
}

export function domainFixture(pattern: string, over: Partial<ServiceDomain> = {}, now = Date.now()): ServiceDomain {
  return {pattern, kind: "domain", origin: "base", check: "alive", checked_at: iso(now, -DAY), dead_since: null, reregistered_at: null, ...over};
}

export function serviceFixture(slug: string, over: Partial<ServiceDetail> = {}, now = Date.now()): ServiceDetail {
  return {
    slug,
    wire_id: 100 + slug.length,
    category_id: "audio",
    name_en: slug,
    name_fa: "نمونه",
    name_fa_reviewed: true,
    logo: null,
    state: "available",
    iranian: false,
    origin: "base",
    flags: [],
    risk: false,
    allowed_regions: null,
    single_reviewed: false,
    domains: [domainFixture(`${slug}.example.com`, {}, now)],
    ...over,
  };
}

export function servicesFixture(now = Date.now()): ServiceDetail[] {
  return [
    serviceFixture("example-music", {name_en: "Example Music", name_fa: "موزیک نمونه", logo: "example-music", domains: [domainFixture("music.example.com", {}, now), domainFixture("cdn.music.example.com", {kind: "full", origin: "import"}, now)]}, now),
    serviceFixture("example-video", {name_en: "Example Video", name_fa: "ویدیوی نمونه", category_id: "video", logo: "example-video", flags: ["registered_again"], domains: [domainFixture("video.example.com", {check: "dead", dead_since: iso(now, -20 * DAY), reregistered_at: iso(now, -3 * DAY)}, now), domainFixture("v.example.net", {origin: "admin"}, now)]}, now),
    serviceFixture("example-chat", {name_en: "Example Chat", name_fa: "پیام‌رسان نمونه", category_id: "social", flags: ["one_domain", "name_unreviewed"], name_fa_reviewed: false, domains: [domainFixture("chat.example.com", {}, now)]}, now),
    serviceFixture("example-bank", {name_en: "Example Bank", name_fa: "بانک نمونه", category_id: "finance", iranian: true, flags: [], domains: [domainFixture("bank.example.ir", {}, now)]}, now),
    serviceFixture("example-old", {name_en: "Example Old", name_fa: "قدیمی نمونه", category_id: "tools", state: "deprecated", flags: ["dead"], domains: [domainFixture("old.example.com", {check: "dead", dead_since: iso(now, -60 * DAY)}, now)]}, now),
    serviceFixture("example-mine", {name_en: "Example Mine", name_fa: "من", category_id: "tools", origin: "admin", domains: [domainFixture("mine.example.org", {origin: "admin"}, now)]}, now),
  ];
}

export function listFixture(name: ListName): ListRow[] {
  if (name === "protected") {
    return [
      {pattern: "shaparak.ir", scope: "domain", origin: "base", flags: []},
      {pattern: "bank.example.ir", scope: "domain", origin: "admin", flags: []},
    ];
  }
  if (name === "infra-denylist") {
    return [
      {pattern: "cdn.example.net", scope: null, origin: "base", flags: []},
      {pattern: "edge.example.org", scope: null, origin: "admin", flags: []},
    ];
  }
  return [
    {pattern: "example.com", scope: "domain", origin: "base", flags: []},
    {pattern: "www.example.org", scope: "host", origin: "import", flags: ["filtered-in-iran"]},
    {pattern: "shop.example.net", scope: "domain", origin: "admin", flags: []},
  ];
}

export function overridesFixture(now = Date.now()): OverrideRow[] {
  return [
    {id: "00000000-0000-4000-8000-000000000d01", target: "no_redirect", key: "shop.example.net", op: "add", note: "checked with the operator", created_at: iso(now, -2 * DAY)},
    {id: "00000000-0000-4000-8000-000000000d02", target: "service", key: "example-mine", op: "add", note: "asked for by a tenant", created_at: iso(now, -5 * DAY)},
    {id: "00000000-0000-4000-8000-000000000d03", target: "service_domain", key: "example-video v.example.net", op: "add", note: "second domain", created_at: iso(now, -4 * DAY)},
  ];
}

export function coverageFixture(): CoverageView {
  return {
    version: 1_765_000_000,
    gate: versionDetailFixture(versionFixture(1)).report.gate,
    categories: [
      {id: "audio", services: 40, one_domain: 6, iranian: 2},
      {id: "finance", services: 25, one_domain: 9, iranian: 18},
      {id: "social", services: 80, one_domain: 12, iranian: 11},
      {id: "tools", services: 120, one_domain: 30, iranian: 4},
      {id: "video", services: 60, one_domain: 5, iranian: 7},
    ],
    iranian: [
      {slug: "example-bank", name_en: "Example Bank", name_fa: "بانک نمونه", domains: 1},
      {slug: "example-shop", name_en: "Example Shop", name_fa: "فروشگاه نمونه", domains: 3},
    ],
    one_domain: [
      {slug: "example-chat", single_reviewed: false},
      {slug: "example-tool", single_reviewed: true},
    ],
  };
}

export function geoipFixture(now = Date.now()): GeoipView {
  const files = (["city", "country", "asn"] as const).map((kind) => ({kind, version: "2026-12", built_at: iso(now, -9 * DAY), size_bytes: kind === "city" ? 130_000_000 : kind === "asn" ? 9_000_000 : 6_000_000, active: true}));
  return {files, next_try_at: iso(now, 20 * DAY)};
}
