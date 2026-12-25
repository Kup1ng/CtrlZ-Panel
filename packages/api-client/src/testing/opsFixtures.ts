import type {
  AcmeAccountView,
  AcmeOrderRow,
  AcmeSettings,
  BundleKind,
  BundleRow,
  CertificateRow,
  NodeBundles,
  TrustView,
  UpdateClass,
  UpdatePath,
  UpdateRow,
} from "../admin/hooks/opsTypes.ts";

// Typed fixtures of the P6 operations routes (p6-ops 10.1), for the mock of `opsMock.ts`, the e2e specs and the unit tests. Times are offsets from
// a `now` the caller can fix, so a card that must read "valid" or "expiring" does so on any day. Hosts and zones are the documentation names of
// the other admin fixtures (example.ir). Nothing here is a key, a token or an address of a real host.

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

export const iso = (now: number, offsetMs: number): string => new Date(now + offsetMs).toISOString();

let counter = 0;
const uuid = () => `00000000-0000-4000-8000-${String(700_000 + ++counter).padStart(12, "0")}`;

const PATH: Record<UpdateClass, UpdatePath> = {
  filters: "source_files",
  services: "source_files",
  geoip: "source_files",
  dnsroot: "root_zone",
  xray: "bundle",
  unbound: "bundle",
  node: "bundle",
  panel: "server_bundle",
  os: "server_bundle",
  certificate: "certificate_upload",
};

/** The online half of the matrix of 6.1: which classes have a source the worker can fetch from. */
const ONLINE: Record<UpdateClass, boolean> = {filters: true, services: true, geoip: true, dnsroot: true, xray: true, unbound: false, node: false, panel: false, os: false, certificate: false};

export function updateRowFixture(cls: UpdateClass, over: Partial<UpdateRow> = {}, now = Date.now()): UpdateRow {
  return {
    class: cls,
    state: "ok",
    enabled: true,
    online: ONLINE[cls],
    path: PATH[cls],
    active_version: 12,
    activated_at: iso(now, -2 * DAY),
    last_try_at: iso(now, -3 * HOUR),
    last_ok_at: iso(now, -3 * HOUR),
    next_try_at: ONLINE[cls] ? iso(now, 21 * HOUR) : undefined,
    failures: 0,
    ...over,
  };
}

/** Ten classes in the states a page must draw: ok, failing, stale, off and never, an offline-only class and the certificate one. */
export function updatesFixture(now = Date.now()): UpdateRow[] {
  return [
    updateRowFixture("filters", {}, now),
    updateRowFixture("services", {state: "failing", failures: 3, last_ok_at: iso(now, -9 * DAY), last_error: "unreachable", next_try_at: iso(now, HOUR), activated_at: iso(now, -9 * DAY)}, now),
    updateRowFixture("geoip", {available_version: "2026.12.1", state: "ok"}, now),
    updateRowFixture("dnsroot", {state: "stale", last_ok_at: iso(now, -6 * DAY), last_error: "signature", failures: 2, activated_at: iso(now, -6 * DAY)}, now),
    updateRowFixture("xray", {available_version: "v26.11.9", active_version: 3}, now),
    updateRowFixture("unbound", {state: "never", active_version: undefined, activated_at: undefined, last_try_at: undefined, last_ok_at: undefined}, now),
    updateRowFixture("node", {state: "ok", active_version: 41}, now),
    updateRowFixture("panel", {state: "ok", active_version: 7, last_error: undefined}, now),
    updateRowFixture("os", {enabled: false, state: "off"}, now),
    updateRowFixture("certificate", {active_version: undefined, activated_at: undefined, last_try_at: iso(now, -20 * MINUTE), last_ok_at: iso(now, -40 * DAY), state: "failing", failures: 1, last_error: "acme_validation_failed"}, now),
  ];
}

export function bundleFixture(kind: BundleKind, version: number, over: Partial<BundleRow> = {}, now = Date.now()): BundleRow {
  return {
    id: uuid(),
    kind,
    version,
    origin: "upload",
    signer: "offline",
    size_bytes: 52_428_800,
    state: "staged",
    built_at: iso(now, -4 * DAY),
    expires_at: iso(now, 60 * DAY),
    ...over,
  };
}

export function bundlesFixture(now = Date.now()): BundleRow[] {
  return [
    bundleFixture("geoip", 9, {state: "active", signer: "panel", origin: "built", size_bytes: 31_457_280, activated_at: iso(now, -1 * DAY)}, now),
    bundleFixture("geoip", 8, {state: "previous", signer: "panel", origin: "built", size_bytes: 31_000_000}, now),
    bundleFixture("dnsroot", 21, {state: "active", signer: "panel", origin: "built", size_bytes: 2_200_000, expires_at: iso(now, 10 * DAY), activated_at: iso(now, -2 * DAY)}, now),
    bundleFixture("xray", 5, {tag: "v26.11.9", state: "staged", size_bytes: 14_000_000, origin: "mirror"}, now),
    bundleFixture("xray", 4, {tag: "v26.10.31", state: "active", size_bytes: 13_800_000, activated_at: iso(now, -20 * DAY)}, now),
    bundleFixture("unbound", 2, {state: "staged", size_bytes: 6_100_000, origin: "cli"}, now),
    bundleFixture("node", 41, {state: "active", size_bytes: 88_000_000, activated_at: iso(now, -5 * DAY)}, now),
    bundleFixture("node", 42, {state: "staged", size_bytes: 88_400_000}, now),
    bundleFixture("os_debs", 3, {state: "failed", size_bytes: 140_000_000, error_code: "files_missing"}, now),
  ];
}

export function nodeBundlesFixture(now = Date.now()): NodeBundles {
  return {
    root_version: 2,
    root_zone: {state: "fresh", serial: 2026120400, expires_at: iso(now, 9 * DAY)},
    reboot_required: true,
    os_version: "Ubuntu 24.04.3 LTS",
    items: [
      {kind: "geoip", wanted: 9, fetched: 9, fetch_state: "ready", installed: 9},
      {kind: "dnsroot", wanted: 21, fetched: 21, fetch_state: "ready", installed: 21},
      {kind: "node", wanted: 42, fetched: 42, fetch_state: "ready", installed: 41},
      {kind: "xray", tag: "v26.11.9", wanted: 5, fetched: 5, fetch_state: "ready", installed: 4},
      {kind: "unbound", wanted: 2, fetch_state: "fetching"},
      {kind: "os_debs", wanted: 3, fetch_state: "failed", fetch_code: "signature", installed: 2},
    ],
  };
}

export function trustFixture(now = Date.now()): TrustView {
  return {
    root_version: 2,
    root_expires_at: iso(now, 700 * DAY),
    grants: [
      {role: "bundle", key_ids: ["k-3f9a21c7", "k-77b0de45", "k-a2c418e9"], threshold: 2, expires_at: iso(now, 700 * DAY)},
      {role: "policy", key_ids: ["k-5d10b8a3"], threshold: 1, expires_at: iso(now, 80 * DAY)},
      {role: "catalog", key_ids: ["k-c19e04f2", "k-e84a7d10"], threshold: 1, expires_at: iso(now, 20 * DAY)},
    ],
    nodes: [
      {node_id: "00000000-0000-4000-8000-000000000a01", name: "tehran-1", root_version: 2},
      {node_id: "00000000-0000-4000-8000-000000000a02", name: "tehran-2", root_version: 1},
      {node_id: "00000000-0000-4000-8000-000000000a03", name: "shiraz-1"},
    ],
  };
}

export const accountFixture = (ca: AcmeAccountView["ca"], state: AcmeAccountView["state"] = "ready", over: Partial<AcmeAccountView> = {}): AcmeAccountView => ({
  ca,
  state,
  accepted: state === "ready",
  deactivate_requested: false,
  eab_set: false,
  ...(state === "terms" ? {terms_url: "https://ca.example.org/terms/v1.8.pdf"} : {}),
  ...over,
});

/** The two records of a web host as the server writes them: the value alone, with no host name in front. */
const caaRecords = (): string[] => ['CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=https://ca.example.org/acme/acct/1"', 'CAA 0 issuewild ";"'];

export function acmeSettingsFixture(over: Partial<AcmeSettings> = {}, now = Date.now()): AcmeSettings {
  return {
    enabled: true,
    ca: "letsencrypt",
    auto_panel: true,
    auto_admin: false,
    accounts: [accountFixture("letsencrypt"), accountFixture("letsencrypt_staging"), accountFixture("zerossl", "new")],
    hosts: [
      {
        kind: "panel",
        host: "panel.example.ir",
        caa: caaRecords(),
        caa_seen_at: iso(now, -2 * HOUR),
        cname: {name: "_acme-challenge.panel.example.ir", target: "_acme-challenge.dns.example.ir"},
        cname_seen_at: iso(now, -HOUR),
        checked_at: iso(now, -3 * MINUTE),
      },
      {
        kind: "claim",
        host: "verify.example.ir",
        caa: caaRecords(),
        caa_seen_at: iso(now, -2 * HOUR),
        cname: {name: "_acme-challenge.verify.example.ir", target: "_acme-challenge.dns.example.ir"},
        checked_at: iso(now, -3 * MINUTE),
      },
      {
        kind: "admin",
        host: "admin.example.ir",
        caa: caaRecords(),
        checked_at: iso(now, -3 * MINUTE),
      },
    ],
    ...over,
  };
}

export function certRowFixture(over: Partial<CertificateRow> = {}, now = Date.now()): CertificateRow {
  return {
    id: uuid(),
    kind: "wildcard",
    source: "issued",
    state: "active",
    names: ["dns.example.ir", "*.dns.example.ir", "*.verify.dns.example.ir"],
    not_before: iso(now, -20 * DAY),
    not_after: iso(now, 70 * DAY),
    created_at: iso(now, -20 * DAY),
    ca: "letsencrypt",
    renew_at: iso(now, 25 * DAY),
    ...over,
  };
}

export function certificatesFixture(now = Date.now()): CertificateRow[] {
  return [
    certRowFixture({}, now),
    certRowFixture({source: "uploaded", ca: undefined, not_after: iso(now, 40 * DAY), renew_at: undefined}, now),
    certRowFixture({kind: "panel", names: ["panel.example.ir"], source: "issued", not_after: iso(now, 12 * DAY), not_before: iso(now, -78 * DAY), renew_at: iso(now, -33 * DAY)}, now),
    certRowFixture({kind: "admin", names: ["admin.example.ir"], source: "uploaded", ca: undefined, not_after: iso(now, -2 * DAY), not_before: iso(now, -90 * DAY), renew_at: undefined}, now),
  ];
}

export function orderFixture(over: Partial<AcmeOrderRow> = {}, now = Date.now()): AcmeOrderRow {
  return {
    id: uuid(),
    ca: "letsencrypt",
    kind: "wildcard",
    purpose: "renew",
    names: ["dns.example.ir", "*.dns.example.ir", "*.verify.dns.example.ir"],
    state: "done",
    created_at: iso(now, -2 * DAY),
    finished_at: iso(now, -2 * DAY + 3 * MINUTE),
    nodes: [
      {node_id: "00000000-0000-4000-8000-000000000a01", name: "tehran-1", acked_at: iso(now, -2 * DAY + MINUTE), seen_at: iso(now, -2 * DAY + 90_000)},
      {node_id: "00000000-0000-4000-8000-000000000a02", name: "tehran-2", acked_at: iso(now, -2 * DAY + MINUTE), seen_at: iso(now, -2 * DAY + 100_000)},
    ],
    ...over,
  };
}

export function ordersFixture(now = Date.now()): AcmeOrderRow[] {
  return [
    orderFixture({purpose: "test", ca: "letsencrypt_staging", state: "done", created_at: iso(now, -4 * HOUR), finished_at: iso(now, -4 * HOUR + 2 * MINUTE)}, now),
    orderFixture(
      {
        kind: "panel",
        names: ["panel.example.ir"],
        state: "failed",
        error_code: "acme_validation_failed",
        error_detail: "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.panel.example.ir",
        created_at: iso(now, -9 * HOUR),
        finished_at: iso(now, -9 * HOUR + 2 * MINUTE),
        nodes: [],
      },
      now,
    ),
    orderFixture(
      {
        state: "waiting_node",
        error_code: "nodes_not_ready",
        missing_nodes: ["00000000-0000-4000-8000-000000000a02"],
        created_at: iso(now, -26 * HOUR),
        finished_at: undefined,
        next_try_at: iso(now, 20 * MINUTE),
        nodes: [
          {node_id: "00000000-0000-4000-8000-000000000a01", name: "tehran-1", acked_at: iso(now, -26 * HOUR), seen_at: iso(now, -26 * HOUR)},
          {node_id: "00000000-0000-4000-8000-000000000a02", name: "tehran-2", acked_at: iso(now, -26 * HOUR)},
        ],
      },
      now,
    ),
    orderFixture({purpose: "issue", created_at: iso(now, -20 * DAY), finished_at: iso(now, -20 * DAY + 3 * MINUTE)}, now),
  ];
}
