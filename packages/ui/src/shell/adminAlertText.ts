import type {AlertRow} from "@ctrlz/api-client/admin/hooks/alerts.ts";
import {UPDATE_CLASSES} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {isUuid} from "@ctrlz/api-client/hooks/support.ts";

import {ACME_ACCOUNT_CAS, acmeAccountWords, CERT_ALERT_KEYS, CERT_ALERT_KINDS} from "../admin/updates/opsParts.ts";

// Spec 13.6. What an operator alert says. The API gives a kind and closed params (`RowParams`), never text, so the
// words are ours: `admin.alerts.<kind>` with the params as values, and a generic line for a kind this client does
// not know yet (the kinds of later phases arrive as `other`). Pure, so the choice of key is tested without a DOM.

/** The gateways the SMS page names, as a visitor knows them. Product names, not words of either language. */
export const PROVIDER_NAMES: Record<string, string> = {sms_ir: "sms.ir", melipayamak: "Melipayamak", noop: "noop"};

/** The classes of an SMS failure (AUTH 9.1). The API may send the name or its number, so both are read. */
const CLASS_BY_NUMBER = ["transient", "auth", "credit", "config", "recipient", "blacklisted"] as const;
export type FailureClass = (typeof CLASS_BY_NUMBER)[number];

function failureClass(value: unknown): FailureClass | undefined {
  if (typeof value === "number") return CLASS_BY_NUMBER[value - 1];
  return CLASS_BY_NUMBER.find((name) => name === value);
}

// The kinds about one node whose only param is `key`, the node's id (internal/hub/hubingest, hubtel/coverage.go). The other
// node alerts name it in `node_id` or `node`; for the other kinds `key` is a stream, a certificate or the hub, never a node.
const NODE_IN_KEY = new Set(["hub_wal_full", "ingest_wal_dropped", "node_log_budget", "node_spool_dropping", "log_batch_refused"]);

const SMS_KINDS = new Set(["sms_gateway", "sms_down", "sms_outbox_cap", "sms_payload"]);

/** An alert about the SMS service: shown on the SMS page as well as in the stack. */
export const isSmsAlert = (alert: Pick<AlertRow, "kind">): boolean => SMS_KINDS.has(alert.kind);

// p6-ops 4.2 item 5: what a trust alert is about, in its `params.key`. A closed set, so a value the API sent never becomes a message key.
const TRUST_KINDS = new Set(["trust_expiring", "trust_critical"]);
const TRUST_SUBJECTS = ["root", "bundle", "policy", "catalog"] as const;

// p6-ops 6.6: the three alerts of an update class, whose `class` (and `key`) is a closed word.
const UPDATE_KINDS = new Set(["update_failed", "update_stale", "update_available"]);

/** The jobs of the worker's periodic runner (internal/worker/periodic), a closed set. A job this page does not know reads as `other`. */
export const PERIODIC_JOBS = [
  "ddns", "enrollments", "expired_rules", "free_counters", "schedule_horizon", "log_pruning", "block_sweep",
  "analytics_sweep", "feedback_sweep", "erasure_sweep", "ops_runs_sweep", "cleanup", "phone_changes", "block_roots",
] as const;

export type AlertText = {
  /** A key under `admin.alerts`. */
  titleKey: string;
  /** A key under `admin.alerts`, or none. */
  textKey?: string;
  /**
   * `node`, `account` and `profile` are the first eight characters of the ids, enough to find a node in the node list or a profile on its
   * account. `endpoint` and `tenant` are the whole ids of a cut Endpoint and its account (endpoint_dns_cut), since there are too many to find
   * one by a part. Each is empty for an alert that names none. Ids and no names: a name is the account's own words. `count` is how many
   * things an alert of the catalogue is about, and 0 where it counts none.
   */
  values: {provider: string; node: string; account: string; profile: string; endpoint: string; tenant: string; count: number};
  /** A key under `admin.alerts` whose words are the `{cause}` of the text. */
  causeKey?: string;
  /** A key under `admin.alerts` whose words are the `{subject}` of the title: what of the root of trust, which certificate or authority, update class or job. */
  subjectKey?: string;
  /** The alert is about the root of trust, so the banner leads to the Trust page. */
  trustPage?: boolean;
  /** The alert is about a certificate, so the banner leads to the Certificates page. */
  certPage?: boolean;
  /** The alert has steps on the node runbook page, so the banner leads to them. */
  runbookAnchor?: "host-filter";
  /** The id of the account the alert is about, for the link to its page. Only ever a UUID. */
  accountId?: string;
  /** The closed code the worker recorded (`no_credentials`, `timeout`...), for a `<Tech>` line. Never user text. */
  code?: string;
};

const param = (alert: Pick<AlertRow, "params">, name: string): unknown => (alert.params as Record<string, unknown>)[name];

/**
 * `known` says which keys the message catalogue has (`t.has`). A kind or a class without a line falls back to the
 * generic one, so a newer API never breaks an older page.
 */
export function alertText(alert: Pick<AlertRow, "kind" | "params">, known: (key: string) => boolean): AlertText {
  const rawProvider = param(alert, "provider");
  const provider = typeof rawProvider === "string" ? (PROVIDER_NAMES[rawProvider] ?? rawProvider) : "";
  const code = typeof param(alert, "code") === "string" ? String(param(alert, "code")) : typeof param(alert, "reason") === "string" ? String(param(alert, "reason")) : undefined;
  // The hub raises most node alerts with `node_id` and three (node_stream_lost, node_cannot_resolve, node_revocation_pending)
  // with `node`; both name the same node. Some name it in `key` alone (NODE_IN_KEY).
  const rawNode = param(alert, "node_id") ?? param(alert, "node") ?? (NODE_IN_KEY.has(alert.kind) ? param(alert, "key") : undefined);
  // The purge that a hold stopped names its account in `id` (internal/worker/analytics); every other alert about an account in `tenant_id`.
  const rawTenant = param(alert, "tenant_id") ?? (alert.kind === "account_purge_held" ? param(alert, "id") : undefined);
  const accountId = typeof rawTenant === "string" && isUuid(rawTenant) ? rawTenant : undefined;
  const rawProfile = param(alert, "profile_id");
  const profile = typeof rawProfile === "string" ? rawProfile.slice(0, 8) : "";
  const id = (name: string): string => {
    const raw = param(alert, name);
    return typeof raw === "string" ? raw : "";
  };
  const values = {
    provider,
    node: typeof rawNode === "string" ? rawNode.slice(0, 8) : "",
    account: accountId?.slice(0, 8) ?? "",
    profile,
    endpoint: id("endpoint_id"),
    tenant: id("tenant_id"),
    count: 0,
  };
  // `catalog_change_held` has two shapes (internal/catalog/importer/alerts.go): a held revision names its source in `subject`; the services
  // that kept their old rows name none, and their number travels as `version`.
  const services = alert.kind === "catalog_change_held" && param(alert, "subject") === undefined;
  const count = param(alert, services ? "version" : "count");
  if (typeof count === "number") values.count = count;

  // T-403: a profile the compiler refuses, or an account it could not compile at all. The reason of both is `profile_failed`; an alert
  // raised before it named the account has none, and reads as the generic line.
  if (alert.kind === "compiler" && code === "profile_failed" && accountId !== undefined) {
    const words = profile ? "compiler_profile_failed" : "compiler_account_failed";
    const cause = `compiler_profile_failed.causes.${String(param(alert, "cause"))}`;
    const causeKey = profile ? (known(cause) ? cause : "compiler_profile_failed.causes.internal") : undefined;
    return {titleKey: `${words}.title`, textKey: `${words}.text`, values, code, causeKey, accountId};
  }

  // The banner is the one push of these two, so it names what ends even for a subject this page does not know.
  if (TRUST_KINDS.has(alert.kind) && known(`${alert.kind}.title`)) {
    const key = param(alert, "key");
    const subject = TRUST_SUBJECTS.find((name) => name === key) ?? "other";
    return {titleKey: `${alert.kind}.title`, textKey: `${alert.kind}.text`, values, code, subjectKey: `trust_subjects.${subject}`, trustPage: true};
  }

  // p6-ops 5.2. The key of these two is a certificate authority and not a certificate, so they are asked before the certificate alerts.
  const account = acmeAccountWords(alert);
  if (account && known(`${account}.title`)) {
    const key = param(alert, "key");
    const ca = ACME_ACCOUNT_CAS.find((name) => name === key) ?? "other";
    return {titleKey: `${account}.title`, textKey: `${account}.text`, values, code, subjectKey: `ca_names.${ca}`, certPage: true};
  }

  // p6-ops 6.6. The banner is the one push of the certificate alerts too, and `caa_missing` says that somebody else can get a certificate of
  // the panel: it names the certificate, from a closed set as above, and leads to the page that has the records.
  if ((CERT_ALERT_KINDS as readonly string[]).includes(alert.kind) && known(`${alert.kind}.title`)) {
    const key = param(alert, "key");
    const subject = CERT_ALERT_KEYS.find((name) => name === key) ?? "other";
    return {titleKey: `${alert.kind}.title`, textKey: `${alert.kind}.text`, values, code, subjectKey: `cert_subjects.${subject}`, certPage: true};
  }

  if (alert.kind === "sms_gateway") {
    const cls = failureClass(param(alert, "class"));
    const textKey = cls && known(`sms_gateway.${cls}`) ? `sms_gateway.${cls}` : "sms_gateway.other";
    return {titleKey: "sms_gateway.title", textKey, values, code};
  }
  // The compiler's alerts share one kind and name their reason in the params (internal/compiler/alerts.go). A reason with words of its own
  // gets them; any other falls to the generic line, as a kind it does not know would. `profile_failed` is left to the branch above: its words
  // name an account, so one that names none would show them with their placeholders unfilled.
  if (alert.kind === "compiler" && code !== undefined && code !== "profile_failed" && known(`compiler_${code}.title`)) {
    return {titleKey: `compiler_${code}.title`, textKey: known(`compiler_${code}.text`) ? `compiler_${code}.text` : undefined, values, code};
  }
  if (services && known("catalog_services_held.title")) return {titleKey: "catalog_services_held.title", textKey: "catalog_services_held.text", values, code};
  // The periodic runner raises one kind for all it does, and the reason says what happened.
  if (alert.kind === "periodic" && code !== undefined && known(`periodic_${code}.title`)) {
    const job = param(alert, "job");
    const subjectKey = code !== "job_failed" ? undefined : `periodic_jobs.${PERIODIC_JOBS.find((name) => name === job) ?? "other"}`;
    return {titleKey: `periodic_${code}.title`, textKey: `periodic_${code}.text`, values, code, subjectKey, accountId};
  }
  // The revocation job shares its kind with the alert of one address it had to leave, which is no failed job.
  if (alert.kind === "node_revoked" && code === "authorized_kept" && known("node_revoked_authorized_kept.title")) {
    return {titleKey: "node_revoked_authorized_kept.title", textKey: "node_revoked_authorized_kept.text", values, code, accountId};
  }
  if (UPDATE_KINDS.has(alert.kind) && known(`${alert.kind}.title`)) {
    const key = param(alert, "class") ?? param(alert, "key");
    const subject = UPDATE_CLASSES.find((name) => name === key) ?? "other";
    return {titleKey: `${alert.kind}.title`, textKey: `${alert.kind}.text`, values, code, subjectKey: `update_classes.${subject}`};
  }
  if (alert.kind === "host_firewall" && known("host_firewall.title")) {
    const cause = `host_firewall.causes.${code}`;
    return {titleKey: "host_firewall.title", textKey: "host_firewall.text", values, code, causeKey: known(cause) ? cause : "host_firewall.causes.other"};
  }
  if (known(`${alert.kind}.title`)) {
    // An alert about an account names it in `tenant_id`, and the banner then links to it.
    const runbookAnchor = alert.kind === "host_filter" ? "host-filter" : undefined;
    return {titleKey: `${alert.kind}.title`, textKey: known(`${alert.kind}.text`) ? `${alert.kind}.text` : undefined, values, code, accountId, runbookAnchor};
  }
  return {titleKey: "generic.title", textKey: "generic.text", values, code};
}
