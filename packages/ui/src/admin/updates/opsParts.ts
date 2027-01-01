import {
  ACME_ERROR_CODES,
  BUNDLE_KINDS,
  DATA_BUNDLE_KINDS,
  ROLLBACK_BUNDLE_KINDS,
  UPDATE_ERROR_CODES,
  UPLOAD_CHUNK_BYTES,
  UPLOAD_MAX_BYTES,
  type BundleKind,
  type BundleRow,
  type NodeBundleRow,
  type TrustGrant,
  type UpdateClass,
  type UpdateRow,
  type UpdateState,
} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";

// p6-ops 6.1, 6.2, 7.4, 4.2 and 10.2. What the Updates, Bundles, Trust and node Versions pages decide before they draw: which action a class
// offers, what a bundle can do and what the confirm must say about it, how long a grant has left, and the command an admin runs on a node.
// The server judges each of these again (10.1's codes); this is the part the page can say at once. No date is read here but the one handed in.

// ---- classes ----------------------------------------------------------------------------------------------------------------------

/** The bundle kind a class brings in by the page upload (6.1), or null for the two that go another way. */
export function classKind(cls: UpdateClass): BundleKind | null {
  if (cls === "panel" || cls === "certificate") return null;
  return cls === "os" ? "os_debs" : cls;
}

/**
 * Where an admin brings a class in by hand: the page upload, the host tool (a `panel` bundle is refused by the page, 6.2 item 2) or the
 * certificate upload of 5.7.
 */
export type UploadWay = "page" | "host" | "certificates";
export function uploadWay(cls: UpdateClass): UploadWay {
  if (cls === "panel") return "host";
  if (cls === "certificate") return "certificates";
  return "page";
}

/** "Fetch now" is for a class with a source and never for `certificate`, whose way is `:issue` (`class_offline_only`). */
export const canFetchNow = (row: Pick<UpdateRow, "class" | "online">): boolean => row.class !== "certificate" && row.online;

/** `certificate` has no bundle, so no version in use and none available: its row shows neither line (p6-ops 5.10 item 7). */
export const hasVersions = (cls: UpdateClass): boolean => cls !== "certificate";

/** The switch of `certificate` is `acme_settings.enabled` (`class_fixed`): the page links there instead of switching. */
export const hasOwnSwitch = (cls: UpdateClass): boolean => cls !== "certificate";

/** A class that has a source but offers it only as a version hint (a binary class is never installed without a person's command, 6.1). */
export const BINARY_CLASSES: readonly UpdateClass[] = ["xray", "unbound", "node", "panel", "os"];

export const CLASS_ORDER: Record<UpdateClass, number> = {filters: 0, services: 1, geoip: 2, dnsroot: 3, xray: 4, unbound: 5, node: 6, panel: 7, os: 8, certificate: 9};

export const STATE_LOOK: Record<UpdateState, {color: "success" | "danger" | "warning" | "default"; icon: "check" | "error" | "warning" | "info"}> = {
  ok: {color: "success", icon: "check"},
  failing: {color: "danger", icon: "error"},
  stale: {color: "warning", icon: "warning"},
  off: {color: "default", icon: "info"},
  never: {color: "default", icon: "info"},
};

const UPDATE_ERRORS = new Set<string>(UPDATE_ERROR_CODES);
const ACME_ERRORS = new Set<string>(ACME_ERROR_CODES);
/**
 * The full message key (under `ops`) of an error code. The update codes and the ACME codes have their own tables (`lastError`, `acmeError`), and a
 * code of one kind turns up where the other is expected (the `certificate` class carries an ACME code), so the key names its own table. A code this
 * page has no sentence for reads as the generic line, never as the raw code.
 */
export const errorKey = (code: string | undefined): `lastError.${string}` | `acmeError.${string}` | null =>
  code === undefined ? null : UPDATE_ERRORS.has(code) ? `lastError.${code}` : ACME_ERRORS.has(code) ? `acmeError.${code}` : "lastError.unknown";

/**
 * The classes in the order of 6.1 whatever order the answer came in. A class the page does not know (a later release's) is dropped, so a row
 * never reads as a blank name.
 */
export function orderedClasses(rows: readonly UpdateRow[]): UpdateRow[] {
  return rows.filter((r) => r.class in CLASS_ORDER).sort((a, b) => CLASS_ORDER[a.class] - CLASS_ORDER[b.class]);
}

/** The alert kinds of 6.6 that a banner on the Updates and Certificates pages lists, with the page each one belongs to. */
export const UPDATE_ALERT_KINDS = ["update_failed", "update_stale", "update_available", "trust_expiring", "trust_critical", "root_refused", "root_zone_refused", "root_stale_isolated", "host_filter"] as const;
export const CERT_ALERT_KINDS = [
  "cert_renew_failed",
  "cert_expiring",
  "cert_critical",
  "cert_revoke_pending",
  "cert_row_refused",
  "cert_apply_late",
  "caa_missing",
  "acme_waiting_node",
  "acme_terms_changed",
] as const;
/** The `params.key` of a certificate alert (6.6), each with words of its own wherever it is named. */
export const CERT_ALERT_KEYS = ["wildcard", "wildcard_prev", "panel", "claim", "admin"] as const;
/** The accounts at a certificate authority that an alert can name in `params.key`, the staging one of the test orders too. */
export const ACME_ACCOUNT_CAS = ["letsencrypt", "letsencrypt_staging", "zerossl"] as const;

/**
 * `cert_revoke_pending` is raised for three things, told apart by `params.code`: a revocation (no code), an account being deactivated and an
 * account that is lost (p6-ops 5.2). The last two are about the panel's account at the authority and not about a certificate: they are
 * retried after another time or not at all, and a lost one asks the admin to write to the authority, so each has words of its own.
 */
export function acmeAccountWords(alert: {kind: string; params?: object}): "acme_account_lost" | "acme_account_deactivating" | null {
  if (alert.kind !== "cert_revoke_pending") return null;
  const code = (alert.params as Record<string, unknown> | undefined)?.code;
  if (code === "acme_account_lost") return "acme_account_lost";
  return code === "account_deactivate" ? "acme_account_deactivating" : null;
}

export type OpsAlertKind = (typeof UPDATE_ALERT_KINDS)[number] | (typeof CERT_ALERT_KINDS)[number];

export type AlertLike = {id: string; severity: "critical" | "warning" | "info"; kind: string; params?: object; resolved_at?: string; created_at: string};

/** The open alerts of the given kinds, `critical` first, and the newest first inside a severity. */
export function alertsOfKinds<A extends AlertLike>(alerts: readonly A[] | undefined, kinds: readonly string[]): A[] {
  const rank = {critical: 0, warning: 1, info: 2} as const;
  return (alerts ?? [])
    .filter((a) => a.resolved_at === undefined && kinds.includes(a.kind))
    .sort((a, b) => rank[a.severity] - rank[b.severity] || Date.parse(b.created_at) - Date.parse(a.created_at));
}

/** The `params.key` of an alert as text (a class, a role or a certificate key), or null. */
export function alertKey(alert: AlertLike): string | null {
  const key = (alert.params as Record<string, unknown> | undefined)?.key;
  return typeof key === "string" && key.length <= 64 ? key : null;
}

// ---- bundles ----------------------------------------------------------------------------------------------------------------------

export const DATA_KINDS = DATA_BUNDLE_KINDS;
export const ROLLBACK_KINDS = ROLLBACK_BUNDLE_KINDS;

export const isDataKind = (kind: BundleKind): boolean => DATA_KINDS.includes(kind);

/**
 * Only a `staged` row of a binary kind can be named active (p6-ops 10.1, O13-r2-1). A data kind is activated by its importer when it is
 * staged, so the route answers `kind_refused` for it; a `previous` row answers `bundle_state` (it comes back through `:rollback`), and an
 * `active` or `failed` row is not one to activate. What the action does is always the one `names_only` text: it changes the version the node
 * pages offer first and installs nothing.
 */
export const canActivate = (row: Pick<BundleRow, "state" | "kind">): boolean => row.state === "staged" && !isDataKind(row.kind);

/**
 * Rollback goes from the `active` row to the `previous` one of the same kind, and only where the kind has an importer that can. Without a
 * `previous` row there is nothing to go back to.
 */
export function canRollback(row: BundleRow, all: readonly BundleRow[]): boolean {
  return row.state === "active" && ROLLBACK_KINDS.includes(row.kind) && all.some((r) => r.kind === row.kind && r.state === "previous");
}

/**
 * `rollback_error` on the class of the same kind says its newest rollback did not go back (6.2 item 5). The request was answered 202 and the
 * Bundles page, where it was asked, learns the answer from GET /updates alone.
 */
export function rollbackFailed(kind: BundleKind, classes: readonly Pick<UpdateRow, "class" | "rollback_error">[] | undefined): boolean {
  return ROLLBACK_KINDS.includes(kind) && (classes ?? []).some((c) => classKind(c.class) === kind && c.rollback_error !== undefined);
}

/** A rollback of the kind waits or runs: the page says so and offers no second one, which the route would refuse (`rollback_open`). */
export function rollbackRunning(kind: BundleKind, classes: readonly Pick<UpdateRow, "class" | "rollback_running">[] | undefined): boolean {
  return ROLLBACK_KINDS.includes(kind) && (classes ?? []).some((c) => classKind(c.class) === kind && c.rollback_running === true);
}

/** The bundle rows by kind, in the order of the kinds, the newest version first inside one. A kind the page does not know is left out. */
export function groupByKind(rows: readonly BundleRow[]): {kind: BundleKind; rows: BundleRow[]}[] {
  return BUNDLE_KINDS.map((kind) => ({kind, rows: rows.filter((r) => r.kind === kind).sort((a, b) => b.version - a.version)})).filter((g) => g.rows.length > 0);
}

/** `expires_at` has passed: a node still uses an installed one, but a new install of that version is refused (7.2). */
export const bundleExpired = (row: Pick<BundleRow, "expires_at">, now: number): boolean => row.expires_at !== undefined && Date.parse(row.expires_at) <= now;

// ---- sizes and the upload ---------------------------------------------------------------------------------------------------------

export type SizeUnit = "B" | "KiB" | "MiB" | "GiB";
/** A size in the largest unit that keeps it at 1 or more. The unit is a Latin symbol and is drawn in `<Tech>`. */
export function sizeParts(bytes: number): {value: number; unit: SizeUnit} {
  const units: SizeUnit[] = ["B", "KiB", "MiB", "GiB"];
  let value = Math.max(0, bytes);
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return {value: i === 0 ? value : Math.round(value * 10) / 10, unit: units[i]!};
}

/** The page takes a file of 1 byte up to 256 MiB; a larger one shows the host command instead (10.2). */
export function uploadFit(size: number): "ok" | "empty" | "too_large" {
  if (size <= 0) return "empty";
  return size > UPLOAD_MAX_BYTES ? "too_large" : "ok";
}

/** The number of 1 MiB chunks of a file; the last one is shorter. */
export const chunkCount = (size: number): number => Math.ceil(size / UPLOAD_CHUNK_BYTES);

/** The host command that imports a file with no limit of the page (6.2 item 1). `FILE` is the path of the file on the server. */
export const IMPORT_COMMAND = "sudo ctrlz bundle import FILE";

// ---- trust ------------------------------------------------------------------------------------------------------------------------

const DAY_MS = 86_400_000;
/** 4.2 item 5: 90 days left is `trust_expiring`, 30 days left or expired is `trust_critical`. */
export const TRUST_WARN_DAYS = 90;
export const TRUST_CRITICAL_DAYS = 30;

export type TrustLevel = "ok" | "expiring" | "critical" | "expired";
export function trustLevel(expiresAt: string, now: number): TrustLevel {
  const left = Math.floor((Date.parse(expiresAt) - now) / DAY_MS);
  if (Date.parse(expiresAt) <= now) return "expired";
  if (left <= TRUST_CRITICAL_DAYS) return "critical";
  if (left <= TRUST_WARN_DAYS) return "expiring";
  return "ok";
}

/** The worst level of the root and its grants, which is the one the header of the Trust page shows. */
export function worstTrust(rootExpiresAt: string, grants: readonly Pick<TrustGrant, "expires_at">[], now: number): TrustLevel {
  const order: TrustLevel[] = ["ok", "expiring", "critical", "expired"];
  return [rootExpiresAt, ...grants.map((g) => g.expires_at)].map((e) => trustLevel(e, now)).reduce((worst, l) => (order.indexOf(l) > order.indexOf(worst) ? l : worst), "ok" as TrustLevel);
}

/** A node's root against the panel's: the chain of 4.2 item 3 brings it forward on its next Heartbeat, so "behind" is not yet a fault. */
export function nodeRootStatus(nodeRoot: number | undefined, panelRoot: number): "current" | "behind" | "unknown" {
  if (nodeRoot === undefined) return "unknown";
  return nodeRoot >= panelRoot ? "current" : "behind";
}

/**
 * The commands of 4.2, as the page offers them to copy. Placeholders are in capitals so no one runs one as it stands. The offline tool takes the
 * version 1 file of `init` as --root, with every rotation installed since as a --chain file, and `root install` takes only the next version,
 * so both file names follow from the version this panel holds.
 */
export function rotationCommands(installed: number): {rotate: string; install: string; newCatalogKey: string} {
  const next = `root-${installed + 1}.json`;
  const chain = Array.from({length: Math.max(0, installed - 1)}, (_, i) => ` --chain root-${i + 2}.json`).join("");
  return {
    rotate: `ctrlz-root rotate --root root.json${chain} --key KEY_A --key KEY_B --out ${next}`,
    install: `sudo ctrlz root install ${next}`,
    newCatalogKey: "sudo ctrlz keys --new catalog --out DIR",
  };
}

// ---- a node's versions ------------------------------------------------------------------------------------------------------------

/** The kinds a node fetches because an admin asked (`node_bundle_wants`). `geoip` and `dnsroot` are always wanted by every node (7.1). */
export const NODE_FETCH_KINDS: readonly BundleKind[] = ["node", "xray", "unbound", "os_debs"];

/** The version that a command would name: the release tag when the bundle has one, else the number of the fetched (or else wanted) version. */
export function commandVersion(row: NodeBundleRow): string | null {
  if (row.tag) return row.tag;
  const version = row.fetched ?? row.wanted;
  return version === undefined ? null : String(version);
}

/**
 * The exact command to run on the node for a kind (7.3, P4 7.1, P4b 7.7), or null for a kind the agent installs by itself (`geoip`,
 * `dnsroot`) and for one with nothing fetched yet. A `node` upgrade names the fetched number, which the node requires.
 */
export function nodeCommand(row: NodeBundleRow): string | null {
  if (row.kind === "geoip" || row.kind === "dnsroot" || row.kind === "filters" || row.kind === "services") return null;
  if (row.fetch_state !== "ready") return null;
  if (row.installed !== undefined && row.fetched !== undefined && row.installed >= row.fetched) return null;
  // The node parser takes exactly one numeric argument (never the tag), so the node bundle names its number.
  if (row.kind === "node") {
    const number = row.fetched ?? row.wanted;
    return number === undefined ? null : `sudo ctrlz-node upgrade ${number}`;
  }
  const version = commandVersion(row);
  if (version === null) return null;
  return `sudo ctrlz-node upgrade ${row.kind === "os_debs" ? "os" : row.kind} ${version}`;
}

export type NodeKindState = "installed" | "ready" | "fetching" | "failed" | "wanted" | "none";
/** One word for a row of the node's Versions tab. */
export function nodeKindState(row: NodeBundleRow): NodeKindState {
  if (row.fetch_state === "failed") return "failed";
  if (row.fetch_state === "fetching") return "fetching";
  if (row.fetch_state === "ready" && (row.installed === undefined || row.fetched === undefined || row.installed < row.fetched)) return "ready";
  if (row.installed !== undefined) return "installed";
  return row.wanted !== undefined ? "wanted" : "none";
}
