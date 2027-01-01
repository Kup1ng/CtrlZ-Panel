// P6 operations (p6-ops 10.1), the shapes of the admin routes for updates, bundles, trust and certificates. The routes are built by O13 and the
// generated `admin.d.ts` does not hold them yet, so the shapes are written here by hand from the tables of 10.1, 3.2 and 5.3, and the one
// seam that reads them is `opsCalls` in `ops.ts`. When O13's OpenAPI lands, these types are replaced by `components["schemas"][...]` and the
// seam by typed `adminApi` calls; nothing else changes. No type here holds a key, a token or a tenant field (11.1).

/** The ten update classes of 3.2 item 4, in the order of the matrix of 6.1. */
export const UPDATE_CLASSES = ["filters", "services", "geoip", "dnsroot", "xray", "unbound", "node", "panel", "os", "certificate"] as const;
export type UpdateClass = (typeof UPDATE_CLASSES)[number];

export const UPDATE_STATES = ["ok", "failing", "stale", "off", "never"] as const;
export type UpdateState = (typeof UPDATE_STATES)[number];

/** The codes of `last_error` (6.6). A `certificate` class also holds the ACME codes of 5.3. */
export const UPDATE_ERROR_CODES = [
  "unreachable",
  "refused",
  "too_large",
  "signature",
  "not_fresh",
  "bad_file",
  "import_failed",
  "held",
  "no_space",
  "version_conflict",
  "kind_refused",
  "files_missing",
  "root_expired",
  "grant_expired",
  "zone_invalid",
  "clock_wrong",
  "node_refused",
  "tree_missing",
  "no_source",
] as const;
export type UpdateErrorCode = (typeof UPDATE_ERROR_CODES)[number];

/** The codes of an ACME order or account (5.2, 5.3). */
export const ACME_ERROR_CODES = [
  "acme_unreachable",
  "acme_rate_limited",
  "acme_validation_failed",
  "acme_terms_needed",
  "acme_eab_needed",
  "acme_refused",
  "acme_result_invalid",
  "names_unwanted",
  "cert_slots_full",
  "caa_missing",
  "cname_missing",
  "nodes_not_ready",
  "acme_not_ready",
  "acme_account_lost",
  "intake_key_missing",
] as const;
export type AcmeErrorCode = (typeof ACME_ERROR_CODES)[number];

/**
 * How a class is brought in with no route out (the "Offline path" column of 6.1). The API names the shape and the page words it:
 * the source files of a catalogue class, the root zone, a plain bundle, a bundle that stays on the server, or an upload of a certificate (5.7).
 */
export type UpdatePath = "source_files" | "root_zone" | "bundle" | "server_bundle" | "certificate_upload";

export type UpdateRow = {
  class: UpdateClass;
  state: UpdateState;
  /** The class's switch. `certificate` has none here: its switch is `acme_settings.enabled`. */
  enabled: boolean;
  /** The class has a source the worker can fetch from. False means "offline only". */
  online: boolean;
  path: UpdatePath;
  /** The newest bundle version in use, and when it became so. Absent before the first one. */
  active_version?: number;
  activated_at?: string;
  /** A newer version that is known and not taken yet (a mirror's or Xray's release). Text, because Xray's is a release tag. */
  available_version?: string;
  last_try_at?: string;
  last_ok_at?: string;
  next_try_at?: string;
  failures: number;
  last_error?: UpdateErrorCode | AcmeErrorCode;
  /** Why an importer holds a version (`held`), 64 bytes at most. */
  held_reason?: string;
  /** The newest `:rollback` of the class waits for the worker or runs. A second one of the kind is refused (`rollback_open`). */
  rollback_running?: boolean;
  /**
   * How the newest `:rollback` of the class ended when it did not go back, or did not finish. The route answered 202 before the worker ran, so this
   * is where the page learns it. Absent while it waits or runs, when it went back and when newer content has gone into use since.
   */
  rollback_error?: string;
};

export type UpdatesView = {items: UpdateRow[]};

/** The kinds a bundle row can have (SC 13). `panel`, `certs` and `images` are refused on import, so no row holds them (6.2 item 2). */
export const BUNDLE_KINDS = ["filters", "services", "geoip", "dnsroot", "xray", "unbound", "node", "os_debs"] as const;
export type BundleKind = (typeof BUNDLE_KINDS)[number];

/** The kinds the panel itself puts to work once they are imported (6.2 item 5). The others stay `staged` for the nodes to fetch. */
export const DATA_BUNDLE_KINDS: readonly BundleKind[] = ["filters", "services", "geoip", "dnsroot"];
/**
 * `:rollback` is a request to an importer, and only these two go back by it (6.2 item 5); any other kind answers `kind_refused`. The
 * sources of `services` are returned one at a time on the Catalogue page, by a person.
 */
export const ROLLBACK_BUNDLE_KINDS: readonly BundleKind[] = ["filters", "geoip"];

export const BUNDLE_STATES = ["staged", "active", "previous", "failed"] as const;
export type BundleState = (typeof BUNDLE_STATES)[number];

export type BundleRow = {
  id: string;
  kind: BundleKind;
  version: number;
  tag?: string;
  origin: "upload" | "cli" | "mirror" | "built";
  signer: "panel" | "offline";
  size_bytes: number;
  state: BundleState;
  built_at: string;
  expires_at?: string;
  activated_at?: string;
  /** The version below which a node refuses this one (`below_min_version`), when the bundle names one. */
  min_version?: number;
  error_code?: UpdateErrorCode;
};

export type Page<T> = {items: T[]; next_cursor?: string};

/** 6.2 and 10.1: the page upload, in 1 MiB chunks. */
export const UPLOAD_CHUNK_BYTES = 1_048_576;
/** The most the page takes (3.2 item 3, 12). A larger file goes in by the host tool. */
export const UPLOAD_MAX_BYTES = 268_435_456;

export type BundleUploadState = "open" | "received" | "taken" | "failed";

export type BundleUpload = {
  id: string;
  size_bytes: number;
  /** Lower-case hex SHA-256 of the whole file, as the browser computed it. */
  sha256: string;
  next_chunk: number;
  state: BundleUploadState;
  /** Why a taken or failed upload ended, in the codes of 6.6. */
  error_code?: UpdateErrorCode;
  /** The row the import made, once `taken` and good. */
  bundle_id?: string;
  created_at: string;
};

export type BundleUploadCreated = {id: string; chunk_bytes: number};

/** What a node reports of one fetchable kind (7.4): what the panel asked for, what it fetched and what runs. */
export type NodeBundleRow = {
  kind: BundleKind;
  /** The release tag of the version that would run (`v26.11.9` for Xray), when the bundle has one: the node command takes it in place of the number. */
  tag?: string;
  wanted?: number;
  fetched?: number;
  fetch_state?: "fetching" | "ready" | "failed";
  fetch_code?: UpdateErrorCode;
  installed?: number;
};

export type RootZoneState = "none" | "fresh" | "stale_online" | "stale_isolated";

export type NodeBundles = {
  items: NodeBundleRow[];
  root_version?: number;
  root_zone?: {state: RootZoneState; serial?: number; expires_at?: string};
  reboot_required: boolean;
  os_version?: string;
};

export type TrustRole = "bundle" | "policy" | "catalog";

export type TrustGrant = {
  role: TrustRole;
  /** Key ids only: never a key. */
  key_ids: string[];
  threshold: number;
  expires_at: string;
};

export type TrustView = {
  root_version: number;
  root_expires_at: string;
  grants: TrustGrant[];
  nodes: {node_id: string; name: string; root_version?: number}[];
};

export const ACME_CAS = ["letsencrypt", "zerossl"] as const;
export type AcmeCa = (typeof ACME_CAS)[number];
/** The three account rows (3.2 item 2): the staging one belongs to `test` orders. */
export type AcmeAccountCa = AcmeCa | "letsencrypt_staging";

export type AcmeAccountState = "new" | "terms" | "ready" | "failed";

export type AcmeAccountView = {
  ca: AcmeAccountCa;
  state: AcmeAccountState;
  terms_url?: string;
  /** The stored terms were accepted by an admin. */
  accepted: boolean;
  /** An account that is `new` and whose deactivation was asked for stays visible until the CA has answered (5.2). */
  deactivate_requested: boolean;
  error_code?: AcmeErrorCode;
  /** Shown for a lost account (`acme_account_lost`), so the admin can write to the CA about it. */
  kid_url?: string;
  /** The EAB fields are stored. Never the values (`eab` is write-only). */
  eab_set: boolean;
};

export type AcmeHostView = {
  /** The claim host has no switch of its own: it is named by the panel's certificate (p6-ops 5.11). */
  kind: "panel" | "claim" | "admin";
  host: string;
  /** The exact CAA records of 5.6 step 1, once the `letsencrypt` account is ready: otherwise empty. */
  caa: string[];
  caa_seen_at?: string;
  /** Step 2, shown only after the worker saw step 1. */
  cname?: {name: string; target: string};
  cname_seen_at?: string;
  /** A CNAME to another name stands at the challenge name. Sent whether or not the CAA records are seen: without it, a missing
   *  `cname_seen_at` means none was seen. */
  cname_other?: boolean;
  /** The last check of the records of this host that got an answer (p6-ops 5.11). Absent before the first one. */
  checked_at?: string;
};

export type AcmeSettings = {
  enabled: boolean;
  ca: AcmeCa;
  auto_panel: boolean;
  auto_admin: boolean;
  accounts: AcmeAccountView[];
  hosts: AcmeHostView[];
};

export type AcmeSettingsPut = {
  enabled: boolean;
  ca: AcmeCa;
  auto_panel: boolean;
  auto_admin: boolean;
  /** Write-only. Sent when the admin typed new keys; the answer never holds them. */
  eab?: {kid: string; hmac: string};
};

export type CertificateKind = "wildcard" | "panel" | "admin";
export type RevokeReason = "key_compromise" | "superseded" | "cessation";

/** `GET /certificates` as P6 extends it (5.7): the P4 row with the CA and the renewal time, and the revocation that is asked for it. */
export type CertificateRow = {
  id: string;
  kind: "wildcard" | "panel" | "admin" | "node_ca" | "zone_ca" | "block_root" | "block_intermediate";
  source: "issued" | "uploaded";
  state: "pending" | "active" | "retired" | "revoked";
  names: string[];
  not_before: string;
  not_after: string;
  created_at: string;
  ca?: string;
  /** Half of the lifetime, or the CA's earlier point (5.4). */
  renew_at?: string;
  revocation?: {reason: RevokeReason; done_at?: string; error_code?: AcmeErrorCode};
};

export const ORDER_STATES = ["queued", "presenting", "validating", "waiting_node", "done", "failed"] as const;
export type OrderState = (typeof ORDER_STATES)[number];

export type AcmeOrderRow = {
  id: string;
  ca?: string;
  kind: CertificateKind;
  purpose: "issue" | "renew" | "test";
  names: string[];
  state: OrderState;
  error_code?: AcmeErrorCode;
  /** The CA's own words, 300 printable ASCII bytes at most. Shown as quoted text in `<Tech>`, never as a sentence of ours. */
  error_detail?: string;
  /** The nodes of the name-server set that have not answered, of a `waiting_node` order. */
  missing_nodes?: string[];
  created_at: string;
  finished_at?: string;
  next_try_at?: string;
  /** Per node of the set: when it acked the challenge and when the hub saw its TXT (5.3 steps 3 to 5). */
  nodes: {node_id: string; name: string; acked_at?: string; seen_at?: string}[];
};

export type IssueRequest = {kind: CertificateKind; purpose: "issue" | "test"; zone?: string};
