import type {WebHostView} from "@ctrlz/api-client/admin/hooks/domain.ts";
import type {AcmeHostView, AcmeSettings, CertificateRow} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";

import {accountOf, CAA_FRESH_MS, covers} from "./certParts.ts";

// p6-ops 5.11. What the panel and admin cards decide before they draw: which hosts a certificate is for, which row the owner chose, when the
// next renewal is, and how far the records at the registrar are. The server judges all of it again; `now` is always handed in.

/** The two certificates of the web hosts. The claim page host is on the panel's (item 1). */
export type WebKind = "panel" | "admin";

const ofKind = <T extends {kind: "panel" | "claim" | "admin"}>(hosts: readonly T[], kind: WebKind): T[] =>
  hosts.filter((h) => h.kind === kind || (kind === "panel" && h.kind === "claim"));

/** What each host of a certificate serves, from the domain settings: the panel's card has the claim page beside the panel. */
export const servedHostsOf = (hosts: readonly WebHostView[] | undefined, kind: WebKind): WebHostView[] => ofKind(hosts ?? [], kind);

/** The records of each host of a certificate, from the ACME settings. */
export const setupHostsOf = (settings: Pick<AcmeSettings, "hosts">, kind: WebKind): AcmeHostView[] => ofKind(settings.hosts, kind);

/**
 * The row the owner chose, as far as the server shows it: the one a host serves as chosen, or the one that waits as chosen. A choice the
 * server ignores (revoked, no longer fitting, in its last 72 hours) is in neither, and the automatic rule is what holds then.
 */
export function chosenId(views: readonly WebHostView[]): string | undefined {
  for (const view of views) {
    if (view.served.why === "chosen") return view.served.certificate_id;
    if (view.waiting?.why === "chosen") return view.waiting.certificate_id;
  }
  return undefined;
}

/** The rows the last apply run installed on the hosts of a certificate. */
export const servedIds = (views: readonly WebHostView[]): Set<string> => new Set(views.flatMap((v) => (v.served.certificate_id ? [v.served.certificate_id] : [])));

export type Renewal = {state: "auto_off"} | {state: "acme_off"} | {state: "due"} | {state: "at"; at: string};

/**
 * The issuer's rule (5.4, 5.11 item 1): nothing is due while a row that is not in revocation and not the chosen one covers every host of the
 * certificate and is before its renewal point, and the next order is at the latest of those points. An issued row carries its point; an
 * uploaded one is renewed at half of its lifetime.
 */
export function renewalOf(args: {kind: WebKind; settings: Pick<AcmeSettings, "enabled" | "auto_panel" | "auto_admin">; rows: readonly CertificateRow[]; hosts: readonly string[]; chosen: string | undefined; now: number}): Renewal {
  const {kind, settings, rows, hosts, chosen, now} = args;
  if (!(kind === "panel" ? settings.auto_panel : settings.auto_admin)) return {state: "auto_off"};
  if (!settings.enabled) return {state: "acme_off"};
  let at = now;
  for (const row of rows) {
    if (row.kind !== kind || row.state !== "active" || row.id === chosen || (row.revocation && !row.revocation.done_at)) continue;
    const from = Date.parse(row.not_before);
    const to = Date.parse(row.not_after);
    if (from > now || to <= now || !hosts.every((h) => covers(row.names, h))) continue;
    const point = row.renew_at ? Date.parse(row.renew_at) : from + (to - from) / 2;
    if (point > at) at = point;
  }
  return at > now ? {state: "at", at: new Date(at).toISOString()} : {state: "due"};
}

/** A CAA record as the fields a registrar's form asks for. Null when the text is not of the shape the server writes, and it is then shown whole. */
export function parseCaa(record: string): {flag: string; tag: string; value: string} | null {
  const m = /^CAA\s+(\d+)\s+([a-z]+)\s+"(.*)"$/.exec(record.trim());
  return m ? {flag: m[1]!, tag: m[2]!, value: m[3]!} : null;
}

/** `stale`: seen, but longer ago than the 24 hours the switch and Issue ask for. */
export type RecordState = "seen" | "stale" | "not_seen";

/** A CNAME also has "another one stands": the owner removes the CAA records only once none does, so it must not read as not seen. */
export type CnameState = RecordState | "other";

export function cnameState(host: {cname_seen_at?: string; cname_other?: boolean}): CnameState {
  if (host.cname_seen_at !== undefined) return "seen";
  return host.cname_other === true ? "other" : "not_seen";
}

export function caaState(seenAt: string | undefined, now: number): RecordState {
  if (seenAt === undefined) return "not_seen";
  return now - Date.parse(seenAt) > CAA_FRESH_MS ? "stale" : "seen";
}

/** Why the automatic switch of a certificate cannot be turned on, the first reason, or null. An OFF is always open. */
export type SwitchBlock = {why: "caa_ca"} | {why: "needs_account"} | {why: "caa_not_seen"; hosts: string[]} | null;

export function switchBlock(kind: WebKind, settings: AcmeSettings, now: number): SwitchBlock {
  if (settings.ca !== "letsencrypt") return {why: "caa_ca"};
  const hosts = setupHostsOf(settings, kind);
  const lacking = hosts.filter((h) => caaState(h.caa_seen_at, now) !== "seen");
  if (hosts.some((h) => h.kind === kind) && lacking.length === 0) return null;
  // Without the account there are no records to add, so that is the thing to say first.
  if (accountOf(settings, "letsencrypt")?.state !== "ready") return {why: "needs_account"};
  return {why: "caa_not_seen", hosts: lacking.map((h) => h.host)};
}

/** Every record of the certificate is seen and its switch is on: the setup is done and folds away. */
export function setupDone(kind: WebKind, settings: AcmeSettings, now: number): boolean {
  const hosts = setupHostsOf(settings, kind);
  return (
    (kind === "panel" ? settings.auto_panel : settings.auto_admin) &&
    hosts.length > 0 &&
    hosts.every((h) => caaState(h.caa_seen_at, now) === "seen" && h.cname_seen_at !== undefined)
  );
}
