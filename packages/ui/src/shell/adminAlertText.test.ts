import {readdirSync, readFileSync} from "node:fs";
import {describe, expect, it} from "vitest";

import {CERT_ALERT_KEYS, CERT_ALERT_KINDS} from "../admin/updates/opsParts.ts";
import {alertText, isSmsAlert, PROVIDER_NAMES} from "./adminAlertText.ts";

// Spec 13.6. What an alert says is chosen by its kind and its closed params; a kind or a class this client does not know falls
// back to the generic words, so a newer API never breaks an older page. The last case proves every key that can be chosen is
// in both languages' catalogues.

type Tree = {[key: string]: string | Tree};
const catalogue = (lang: string) => (JSON.parse(readFileSync(new URL(`../../../i18n/messages/${lang}/admin.json`, import.meta.url), "utf8")) as {alerts: Tree}).alerts;

// The key is read from a JSON file, so a missing one is a failed test with its name, not an undefined that tsc (noUncheckedIndexedAccess) rightly refuses.
const entry = (lang: string, kind: string): {title: string; text: string} => {
  const found = (catalogue(lang) as unknown as Record<string, {title: string; text: string} | undefined>)[kind];
  if (!found) throw new Error(`${lang} alerts.${kind} is missing`);
  return found;
};

const has = (tree: Tree) => (key: string) => {
  let node: string | Tree | undefined = tree;
  for (const part of key.split(".")) node = typeof node === "object" ? node[part] : undefined;
  return typeof node === "string";
};

describe("alertText", () => {
  const known = has(catalogue("en"));

  it("names the gateway by its product name and the failure by its class, whether the class is a word or a number", () => {
    const named = alertText({kind: "sms_gateway", params: {provider: "sms_ir", class: "credit", code: "no_credit"}}, known);
    expect(named).toMatchObject({titleKey: "sms_gateway.title", textKey: "sms_gateway.credit", values: {provider: "sms.ir"}, code: "no_credit"});
    expect(alertText({kind: "sms_gateway", params: {provider: "melipayamak", class: 2}}, known)).toMatchObject({textKey: "sms_gateway.auth", values: {provider: "Melipayamak"}});
  });

  it("uses the other line for a class it does not know, and keeps an unknown provider as it came", () => {
    expect(alertText({kind: "sms_gateway", params: {provider: "newco", class: 99}}, known)).toMatchObject({textKey: "sms_gateway.other", values: {provider: "newco"}});
  });

  it("has a line for each SMS kind", () => {
    for (const kind of ["sms_down", "sms_outbox_cap", "sms_payload"]) expect(alertText({kind, params: {}}, known)).toMatchObject({titleKey: `${kind}.title`, textKey: `${kind}.text`});
  });

  // p6-ops 4.2 item 5. The banner is the only push of these two alerts. Mutant: either kind reads as the generic line, names no subject or
  // the wrong one, lets the API's key become a message key, or gives no way to the Trust page.
  it("says in both languages which part of the root of trust ends, and leads to the Trust page", () => {
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const kind of ["trust_expiring", "trust_critical"]) {
        for (const key of ["root", "bundle", "policy", "catalog"]) {
          const words = alertText({kind, params: {key, version: 2, expires_at: 1_800_000_000}}, there);
          expect(words, `${lang} ${kind} ${key}`).toMatchObject({titleKey: `${kind}.title`, textKey: `${kind}.text`, subjectKey: `trust_subjects.${key}`, trustPage: true});
          expect(there(words.titleKey) && there(words.textKey!) && there(words.subjectKey!), `${lang} ${kind} ${key}`).toBe(true);
          expect(entry(lang, kind).title, `${lang} ${kind}`).toContain("{subject}");
        }
        expect(alertText({kind, params: {key: "newer.title"}}, there).subjectKey, `${lang} ${kind}`).toBe("trust_subjects.other");
        expect(there("trust_subjects.other") && there("openTrust"), lang).toBe(true);
      }
    }
  });

  // p6-ops 6.6, J46-trust2-1. The banner is the only push of these alerts. Mutant: a kind of CERT_ALERT_KINDS reads as the generic line,
  // names no certificate or the wrong one, lets the API's key become a message key, or gives no way to the Certificates page.
  it("says in both languages which certificate each certificate alert is about, and leads to the Certificates page", () => {
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const kind of CERT_ALERT_KINDS) {
        for (const key of CERT_ALERT_KEYS) {
          const words = alertText({kind, params: {key, code: "caa_missing"}}, there);
          expect(words, `${lang} ${kind} ${key}`).toMatchObject({titleKey: `${kind}.title`, textKey: `${kind}.text`, subjectKey: `cert_subjects.${key}`, certPage: true});
          expect(there(words.titleKey) && there(words.textKey!) && there(words.subjectKey!), `${lang} ${kind} ${key}`).toBe(true);
        }
        expect(alertText({kind, params: {key: "letsencrypt"}}, there).subjectKey, `${lang} ${kind}`).toBe("cert_subjects.other");
      }
      for (const kind of ["caa_missing", "cert_critical", "cert_renew_failed", "cert_apply_late"]) expect(entry(lang, kind).title, `${lang} ${kind}`).toContain("{subject}");
      expect(there("cert_subjects.other") && there("openCertificates"), lang).toBe(true);
    }
  });

  // J46-trust3-1. The alerts of the admin account functions (0211, 0212, 0216, 0217) are what tells the other administrators of an act on an
  // account. The kinds are read from the migrations, so one added without words fails here. Mutant: a kind reads as the generic line, or an
  // alert that names its account gives no link to it.
  it("has words in both languages for every alert the account functions raise, and links to the account they name", () => {
    const dir = new URL("../../../../migrations/postgres/", import.meta.url);
    const kinds = new Set<string>();
    for (const name of readdirSync(dir).filter((f) => f.endsWith(".sql"))) {
      for (const found of readFileSync(new URL(name, dir), "utf8").matchAll(/'((?:user|account)_[a-z_]+)',\s*pg_catalog\.jsonb_build_object\('(?:user|tenant)_id'/g)) kinds.add(found[1]!);
    }
    expect([...kinds].sort()).toEqual(expect.arrayContaining(["account_delete_by_admin", "user_account_undeleted", "user_phone_change_by_admin", "user_phone_changed", "user_reset_by_admin"]));
    const tenant = "0f5c9a2e-1111-4222-8333-444455556666";
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const kind of kinds) {
        const words = alertText({kind, params: {tenant_id: tenant}}, there);
        expect(words, `${lang} ${kind}`).toMatchObject({titleKey: `${kind}.title`, textKey: `${kind}.text`, accountId: tenant, values: {account: "0f5c9a2e"}});
        expect(there(words.titleKey) && there(words.textKey!), `${lang} ${kind}`).toBe(true);
      }
      expect(entry(lang, "account_delete_by_admin").title, lang).toContain("{account}");
    }
  });

  // J46-trust3-2. Mutant: a lost or deactivating account reads as a revocation, which promises a retry after six hours.
  it("words an account that is lost or being deactivated apart from a revocation, and names the authority", () => {
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const [code, words] of [["acme_account_lost", "acme_account_lost"], ["account_deactivate", "acme_account_deactivating"]] as const) {
        for (const ca of ["letsencrypt", "letsencrypt_staging", "zerossl"]) {
          const got = alertText({kind: "cert_revoke_pending", params: {key: ca, code}}, there);
          expect(got, `${lang} ${code} ${ca}`).toMatchObject({titleKey: `${words}.title`, textKey: `${words}.text`, subjectKey: `ca_names.${ca}`, certPage: true});
          expect(there(got.titleKey) && there(got.textKey!) && there(got.subjectKey!), `${lang} ${code} ${ca}`).toBe(true);
        }
        expect(alertText({kind: "cert_revoke_pending", params: {key: "newer", code}}, there).subjectKey, lang).toBe("ca_names.other");
        expect(there("ca_names.other"), lang).toBe(true);
      }
      expect(alertText({kind: "cert_revoke_pending", params: {key: "panel"}}, there).titleKey, lang).toBe("cert_revoke_pending.title");
    }
  });

  // T404-loc-2. Mutant: the alert of a stuck or failed locations_changed job reads as the generic line, which says nothing of the flags.
  it("has its own words in both languages for a location job that did not finish", () => {
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const reason of ["job_stuck", "job_failed"]) {
        const words = alertText({kind: "locations_changed", params: {reason, job_id: "0f5c9a2e-1111-4222-8333-444455556666"}}, there);
        expect(words, `${lang} ${reason}`).toMatchObject({titleKey: "locations_changed.title", textKey: "locations_changed.text"});
        expect(there(words.titleKey) && there(words.textKey!), `${lang} ${reason}`).toBe(true);
      }
    }
  });

  it("has a line for each node alert of P4 and P4b, and names the node by the start of its id", () => {
    const kinds = ["nft_failed", "xray_down", "block_key_missing", "grants_full", "xray_stuck", "location_down", "xray_upgrade_blocked", "proxy_unreachable", "node_stream_lost", "node_clock_skew", "catalog_node_lag"];
    const id = "0f5c9a2e-1111-4222-8333-444455556666";
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const kind of kinds) {
        const words = alertText({kind, params: {key: id, node_id: id}}, there);
        expect(words, `${lang} ${kind}`).toMatchObject({titleKey: `${kind}.title`, textKey: `${kind}.text`, values: {node: "0f5c9a2e"}});
        expect(there(words.titleKey), `${lang} ${kind} title`).toBe(true);
        expect(there(words.textKey ?? ""), `${lang} ${kind} text`).toBe(true);
      }
    }
  });

  it("has a line in both languages for each other alert the hub raises, so none falls to the generic words", () => {
    const kinds = [
      "failover_membership", "failover_withdrawal", "failover_withdrawal_resolve", "failover_failback", "failover_hold", "failover_release", "failover_force_failback",
      "failover_flapping", "failover_event_not_committed", "zone_ca_reissued", "zone_invalid", "wildcard_unusable", "nts_leaf_written", "node_outdated_free",
      "node_address_role", "node_cannot_resolve", "node_revocation_pending", "node_quarantine_two_nodes", "node_ca_changed", "node_ahead_of_log", "log_view_stuck", "ingest_refused_after_restore",
    ];
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const kind of kinds) {
        const words = alertText({kind, params: {}}, there);
        expect(words.titleKey, `${lang} ${kind}`).toBe(`${kind}.title`);
        expect(there(words.textKey ?? ""), `${lang} ${kind} text`).toBe(true);
      }
    }
  });

  it("names the node of an alert the hub raises with `node` and not `node_id`", () => {
    const id = "0f5c9a2e-1111-4222-8333-444455556666";
    for (const kind of ["node_stream_lost", "node_cannot_resolve", "node_revocation_pending"]) {
      expect(alertText({kind, params: {key: id, node: id}}, () => true).values.node, kind).toBe("0f5c9a2e");
    }
  });

  // Rows F3 to F6 of the pair table (shared-contract 8a.6) act on one node X, which is whichever node of the pair was withdrawn, so the
  // title names it; a title that says "the primary node" is wrong when X is the fallback. F4 withdraws X, so its text must not say that
  // the hub moves nothing (GTP-r1-1, GTP-r1-2).
  it("names the node in the alerts of a failback, a hold, a release, a forced failback and a flapping node, and says that a hold takes the node out", () => {
    for (const lang of ["en", "fa"]) {
      for (const kind of ["failover_failback", "failover_hold", "failover_release", "failover_force_failback", "failover_flapping"]) {
        expect(entry(lang, kind).title, `${lang} ${kind}`).toContain("{node}");
      }
    }
    const en = {
      failover_hold: entry("en", "failover_hold"),
      failover_failback: entry("en", "failover_failback"),
      failover_flapping: entry("en", "failover_flapping"),
    };
    expect(en.failover_hold.text).not.toMatch(/moves nothing|stay as it is/i);
    expect(en.failover_hold.text).toMatch(/out of the DNS answer/);
    expect(en.failover_failback.title).not.toMatch(/primary/i);
    // GTP-r2-1, -2: the flapping node is the one the alert names, which may be the fallback, so no text sends the operator to "the primary".
    expect(en.failover_flapping.text).not.toMatch(/primary/i);
    expect(en.failover_flapping.text).toMatch(/{node}/);
    const faFlap = entry("fa", "failover_flapping").text;
    expect(faFlap).not.toContain("اصلی");
    // GTP-r3-1, -2: the day is how long the stricter wait lasts (zone.Flap, FlapFor), and the wait itself is StableFlapping, 1800 s instead of 300 s.
    expect(en.failover_flapping.text).toMatch(/30 minutes/);
    expect(en.failover_flapping.text).not.toMatch(/for a day before/);
    expect(faFlap).toMatch(/۳۰|30/);
    expect(faFlap).not.toContain("یک روز");
  });

  it("has words in both languages for the compiler's catalog_missing alert, and the other reasons of the compiler keep the generic line", () => {
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      expect(alertText({kind: "compiler", params: {reason: "catalog_missing"}}, there), lang).toMatchObject({titleKey: "compiler_catalog_missing.title", textKey: "compiler_catalog_missing.text", code: "catalog_missing"});
      expect(there("compiler_catalog_missing.title") && there("compiler_catalog_missing.text"), lang).toBe(true);
      // An alert written before it named its account: nothing to say beyond the generic line.
      expect(alertText({kind: "compiler", params: {reason: "profile_failed"}}, there), lang).toMatchObject({titleKey: "generic.title"});
    }
  });

  // T-403. Mutant: the alert names no account, profile or reason, or an unknown cause shows a message key.
  it("names the account, the profile and the cause of a profile that did not compile, in both languages", () => {
    const tenant = "0f5c9a2e-1111-4222-8333-444455556666";
    const profile = "7b1d2c3e-1111-4222-8333-444455556666";
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const cause of ["wildcard_suffix", "rule", "target", "service", "filter", "options", "internal"]) {
        const words = alertText({kind: "compiler", params: {reason: "profile_failed", tenant_id: tenant, profile_id: profile, cause}}, there);
        expect(words, `${lang} ${cause}`).toMatchObject({titleKey: "compiler_profile_failed.title", textKey: "compiler_profile_failed.text", causeKey: `compiler_profile_failed.causes.${cause}`, accountId: tenant, values: {account: "0f5c9a2e", profile: "7b1d2c3e"}});
        expect(there(words.causeKey!), `${lang} ${cause}`).toBe(true);
      }
      expect(alertText({kind: "compiler", params: {reason: "profile_failed", tenant_id: tenant, profile_id: profile, cause: "newer"}}, there).causeKey).toBe("compiler_profile_failed.causes.internal");
      const account = alertText({kind: "compiler", params: {reason: "profile_failed", tenant_id: tenant}}, there);
      expect(account, lang).toMatchObject({titleKey: "compiler_account_failed.title", accountId: tenant});
      expect(account.causeKey, lang).toBeUndefined();
      expect(there("compiler_account_failed.title") && there("compiler_account_failed.text") && there("openAccount"), lang).toBe(true);
      // Only an id becomes a link.
      expect(alertText({kind: "compiler", params: {reason: "profile_failed", tenant_id: "../../x"}}, there).accountId, lang).toBeUndefined();
    }
  });

  it("has words in both languages for the compiler's two log restart reasons (p7-admin-ops 9.8), and names the node that is ahead of the log", () => {
    const id = "0f5c9a2e-1111-4222-8333-444455556666";
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const reason of ["log_restart_failed", "log_restart_clock"]) {
        expect(alertText({kind: "compiler", params: {reason}}, there), `${lang} ${reason}`).toMatchObject({titleKey: `compiler_${reason}.title`, textKey: `compiler_${reason}.text`, code: reason});
        expect(there(`compiler_${reason}.title`) && there(`compiler_${reason}.text`), `${lang} ${reason}`).toBe(true);
      }
      expect(alertText({kind: "node_ahead_of_log", params: {node_id: id, applied_seq: 9, head: 3}}, there), lang).toMatchObject({titleKey: "node_ahead_of_log.title", textKey: "node_ahead_of_log.text", values: {node: "0f5c9a2e"}});
    }
  });

  it("names the node, the Endpoint and the account of a cut Endpoint, in both languages (p4-nodes 7.6a)", () => {
    const params = {key: "k", node_id: "0f5c9a2e-1111-4222-8333-444455556666", endpoint_id: "11111111-2222-4333-8444-555566667777", tenant_id: "99999999-8888-4777-8666-555544443333"};
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      expect(alertText({kind: "endpoint_dns_cut", params}, there), lang).toMatchObject({
        titleKey: "endpoint_dns_cut.title",
        textKey: "endpoint_dns_cut.text",
        values: {node: "0f5c9a2e", endpoint: params.endpoint_id, tenant: params.tenant_id},
      });
      const words = entry(lang, "endpoint_dns_cut");
      expect(words.title, `${lang} title`).toContain("{node}");
      for (const value of ["{node}", "{endpoint}", "{tenant}"]) expect(words.text, `${lang} ${value}`).toContain(value);
    }
  });

  it("words the shared alert of a node with more cut Endpoints than are named (p4-nodes 7.6a)", () => {
    const shared = {node_id: "0f5c9a2e-1111-7000-8000-000000000001", key: "0f5c9a2e-1111-7000-8000-000000000001"};
    for (const lang of ["en", "fa"]) {
      // Catches: the kind without words in one language, which reads as the generic line.
      expect(alertText({kind: "endpoint_dns_cut_many", params: shared}, has(catalogue(lang))), lang).toMatchObject({
        titleKey: "endpoint_dns_cut_many.title",
        textKey: "endpoint_dns_cut_many.text",
        values: {node: "0f5c9a2e"},
      });
      const words = entry(lang, "endpoint_dns_cut_many");
      expect(words.title, `${lang} title`).toContain("{node}");
      expect(words.text, `${lang} text`).toContain("{node}");
    }
  });

  // T-005. The kinds are read from the Go source of the hub's alerts, so a kind added there without words fails here.
  // Mutant: a kind reads as the generic line in one language; or an alert about a node shows a title that names none.
  it("reads no kind the hub can raise as the generic line, and names the node of a node alert", () => {
    const dir = new URL("../../../../internal/store/", import.meta.url);
    const kinds = new Set<string>();
    for (const name of readdirSync(dir).filter((f) => f.endsWith(".go") && !f.endsWith("_test.go"))) {
      for (const found of readFileSync(new URL(name, dir), "utf8").matchAll(/\bHubAlert\w*\s+HubAlertKind\s*=\s*"([a-z0-9_]+)"/g)) kinds.add(found[1]!);
    }
    expect([...kinds]).toEqual(expect.arrayContaining(["host_filter", "root_refused", "hub_wal_full", "log_batch_refused", "endpoint_dns_cut"]));
    expect(kinds.size).toBeGreaterThanOrEqual(50);
    // The params of each as the hub sends them: `node_id` for the Heartbeat's kinds, `key` alone for those of the ingest.
    const id = "0f5c9a2e-1111-4222-8333-444455556666";
    const byNodeId = ["nft_failed", "xray_down", "block_key_missing", "grants_full", "xray_stuck", "location_down", "xray_upgrade_blocked", "proxy_unreachable", "root_refused", "root_zone_refused", "root_stale_isolated", "host_filter", "catalog_node_lag", "node_ahead_of_log"];
    const byKey = ["hub_wal_full", "ingest_wal_dropped", "node_log_budget", "node_spool_dropping", "log_batch_refused"];
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      for (const kind of kinds) {
        const words = alertText({kind, params: {}}, there);
        expect(words.titleKey, `${lang} ${kind}`).not.toBe("generic.title");
        expect(there(words.titleKey) && there(words.textKey ?? ""), `${lang} ${kind}`).toBe(true);
      }
      for (const [list, params] of [[byNodeId, {key: id, node_id: id}], [byKey, {key: id}]] as const) {
        for (const kind of list) {
          expect(kinds.has(kind), kind).toBe(true);
          const words = alertText({kind, params}, there);
          expect(words.values.node, `${lang} ${kind}`).toBe("0f5c9a2e");
          expect(entry(lang, kind).title, `${lang} ${kind}`).toContain("{node}");
        }
      }
      // A stream or the hub in `key` is no node.
      expect(alertText({kind: "ingest_stopped", params: {key: "counters"}}, there).values.node, lang).toBe("");
      expect(alertText({kind: "host_filter", params: {key: id, node_id: id}}, there).runbookAnchor, lang).toBe("host-filter");
      expect(there("openRunbook"), lang).toBe(true);
    }
  });

  it("falls back to the generic words for a kind of a later phase", () => {
    expect(alertText({kind: "other", params: {}}, known)).toMatchObject({titleKey: "generic.title", textKey: "generic.text"});
    expect(alertText({kind: "tls_expiring", params: {}}, known).titleKey).toBe("generic.title");
  });

  it("carries the worker reason as the code when there is no code", () => {
    expect(alertText({kind: "sms_payload", params: {reason: "bad_payload"}}, known).code).toBe("bad_payload");
  });

  it("every key it can choose is in the English and the Persian catalogue", () => {
    const kinds = ["sms_down", "sms_outbox_cap", "sms_payload", "other"];
    const classes = ["transient", "auth", "credit", "config", "recipient", "blacklisted", "nonsense"];
    for (const lang of ["en", "fa"]) {
      const there = has(catalogue(lang));
      const chosen = [
        ...kinds.map((kind) => alertText({kind, params: {}}, there)),
        ...classes.map((cls) => alertText({kind: "sms_gateway", params: {provider: "sms_ir", class: cls}}, there)),
      ];
      for (const words of chosen) {
        expect(there(words.titleKey), `${lang} ${words.titleKey}`).toBe(true);
        if (words.textKey) expect(there(words.textKey), `${lang} ${words.textKey}`).toBe(true);
      }
    }
  });
});

describe("isSmsAlert and the provider names", () => {
  it("knows the four SMS kinds and no other", () => {
    for (const kind of ["sms_gateway", "sms_down", "sms_outbox_cap", "sms_payload"]) expect(isSmsAlert({kind})).toBe(true);
    for (const kind of ["other", "smsx", ""]) expect(isSmsAlert({kind})).toBe(false);
  });
  it("names the three gateways", () => {
    expect(PROVIDER_NAMES).toMatchObject({sms_ir: "sms.ir", melipayamak: "Melipayamak", noop: "noop"});
  });
});
