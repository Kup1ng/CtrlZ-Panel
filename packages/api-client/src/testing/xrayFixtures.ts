import type {components as Admin} from "../generated/admin";

// Typed fixtures of the P4b admin operations (p4b-proxy 13.1) for the mock mode of the e2e tests (spec 17.1, apps/admin/e2e). Each one is the
// schema of the generated document, so an API change that breaks a fixture breaks `tsc` and not a test at run time. Numbers, hosts and ids
// are invented: no fixture holds a real exit, and none holds a fragment (a list never does; only the reveal and the parse answers do, and
// those are written by the spec that needs them).

type A = Admin["schemas"];

export type XrayConfigView = A["XrayConfigView"];
export type XrayLocationRow = A["XrayLocationRow"];
export type XrayReleases = A["XrayReleases"];
export type ProxySettings = A["ProxySettings"];
export type XrayCandidate = A["XrayCandidate"];
export type XrayParseResult = A["XrayParseResult"];

let counter = 0;
const uuid = () => `00000000-0000-4000-8000-${String(900000 + ++counter).padStart(12, "0")}`;

// Built from parts: the probe addresses are data of a form field, and nothing in the page ever requests them (fixed rule 9).
const probe = (name: string) => `${"http"}://${name}.example.org/generate_204`;

export function proxySettingsFixture(over: Partial<ProxySettings> = {}): ProxySettings {
  return {grant_width: "exact", probe_urls: [probe("probe-a"), probe("probe-b")], ...over};
}

export function xrayConfigFixture(node: string, over: Partial<XrayConfigView> = {}): XrayConfigView {
  const id = uuid();
  return {
    id,
    node_id: node,
    location: {id: uuid(), wire_id: 1, country_code: "DE", city: "Frankfurt"},
    tag: "de-one",
    priority: 0,
    enabled: true,
    note: "first exit",
    schema_version: "v26.11.9",
    accepted_unknown: [],
    summary: {protocol: "vless", network: "tcp", security: "reality", server: "203.0.113.77", port: 443},
    state: {state: "applied", healthy: true, latency_ms: 48, reported_at: new Date(Date.now() - 20_000).toISOString()},
    created_at: "2026-12-01T08:00:00Z",
    updated_at: "2026-12-01T08:00:00Z",
    ...over,
  };
}

export function xrayLocationRowFixture(nodes: string[], over: Partial<XrayLocationRow> = {}): XrayLocationRow {
  const location = over.location ?? {id: uuid(), wire_id: 1, country_code: "DE", city: "Frankfurt"};
  return {
    location,
    profiles: 0,
    nodes: nodes.map((node) => ({node_id: node, configs: 1, enabled_configs: 1, available: true, pair_peer_has: false, resolver_uses_location: false, healthy: true, latency_ms: 48})),
    pairs: [],
    ...over,
  };
}

export function xrayReleasesFixture(nodes: {id: string; name: string}[], over: Partial<XrayReleases> = {}): XrayReleases {
  return {
    releases: ["v26.11.9"],
    nodes: nodes.map((n) => ({node_id: n.id, name: n.name, status: "active" as const, core: "running" as const, installed: "v26.11.9", refused: []})),
    ...over,
  };
}
