import type {
  AcmeAccountCa,
  AcmeAccountView,
  AcmeHostView,
  AcmeOrderRow,
  AcmeSettings,
  CertificateKind,
  CertificateRow,
  RevokeReason,
} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";

// p6-ops 5.1 to 5.6 and 10.2. What the Certificates page decides before it draws a card or enables a button: the name set each card stands
// for, the one row the hub would serve (`Choose`, 5.5), the state word of the card, what a revocation takes and what a retire leaves behind.
// The server judges every one of these again (10.1's codes); the card says it first, in words. `now` is always handed in.

const WILDCARD_LIVE_KINDS = ["wildcard", "panel", "admin"] as const;
export const isIssuableKind = (kind: string): kind is CertificateKind => (WILDCARD_LIVE_KINDS as readonly string[]).includes(kind);

/** The three names of a zone's wildcard certificate (5.1): the zone, its wildcard and the verify wildcard. */
export const zoneNames = (zone: string): string[] => [zone, `*.${zone}`, `*.verify.${zone}`];

/** A card of the page: the wildcard of a live zone, the one of the zone that is ending, and the two web hosts. */
export type CardTarget = {id: string; kind: CertificateKind; /** `wildcard_prev` is the zone of a transition that has not ended (6.6's key). */ key: "wildcard" | "wildcard_prev" | "panel" | "admin"; name: string};

/**
 * The cards from the domain settings (P4): one wildcard card for the live zone, one for the previous zone while its transition runs, and one for
 * each host that is set. A deployment with no zone has no wildcard card, and the page says so and links to the Domain page (`domain_not_set`).
 */
export function cardTargets(domain: {dns_zone?: string; prev_dns_zone?: string; panel_host?: string; admin_host?: string; transition_until?: string}, now: number): CardTarget[] {
  const out: CardTarget[] = [];
  if (domain.dns_zone) out.push({id: "wildcard", kind: "wildcard", key: "wildcard", name: domain.dns_zone});
  if (domain.prev_dns_zone && domain.transition_until && Date.parse(domain.transition_until) > now) out.push({id: "wildcard_prev", kind: "wildcard", key: "wildcard_prev", name: domain.prev_dns_zone});
  if (domain.panel_host) out.push({id: "panel", kind: "panel", key: "panel", name: domain.panel_host});
  if (domain.admin_host) out.push({id: "admin", kind: "admin", key: "admin", name: domain.admin_host});
  return out;
}

/** The names a row of this card must carry: the zone's three, or the host. */
export const namesOf = (target: CardTarget): string[] => (target.kind === "wildcard" ? zoneNames(target.name) : [target.name]);

/** Whether one of a certificate's names covers a host (RFC 6125): the name itself, or a wildcard in place of its first label. */
export function covers(names: readonly string[], host: string): boolean {
  const dot = host.indexOf(".");
  return names.includes(host) || (dot > 0 && names.includes(`*${host.slice(dot)}`));
}

/**
 * Whether a row belongs to a card: the kind is the card's, and the row's names include every name of the zone, or cover the host. An uploaded
 * wildcard certificate of a web host's domain serves that host, so its card has to show it.
 */
export function rowBelongs(row: Pick<CertificateRow, "kind" | "names">, target: CardTarget): boolean {
  if (row.kind !== target.kind) return false;
  return target.kind === "wildcard" ? zoneNames(target.name).every((n) => row.names.includes(n)) : covers(row.names, target.name);
}

const validNow = (row: CertificateRow, now: number): boolean => row.state === "active" && Date.parse(row.not_before) <= now && Date.parse(row.not_after) > now;
const revoking = (row: CertificateRow): boolean => row.revocation !== undefined && row.revocation.done_at === undefined;

/** From this long before its end the owner's choice gives way to a row that ends later (5.11 item 3). */
export const CHOICE_ENDS_MS = 72 * 3_600_000;

/**
 * 5.5 `Choose`: of the active rows valid now, the one with the latest `not_after`, a tie to the newest id. A row that has a revocation asked
 * for it is picked only when there is no other. The owner's choice (`chosen`, 5.11) wins over a row that ends later until its last 72 hours.
 * The page has no key and no chain, so it cannot run the row check: it judges by the columns and the server's `state`.
 */
export function chooseRow(rows: readonly CertificateRow[], now: number, chosen?: string): CertificateRow | null {
  const live = rows.filter((r) => validNow(r, now));
  const best = (list: CertificateRow[]) => [...list].sort((a, b) => Date.parse(b.not_after) - Date.parse(a.not_after) || (a.id < b.id ? 1 : -1))[0] ?? null;
  const fit = live.filter((r) => !revoking(r));
  const latest = best(fit);
  const pinned = fit.find((r) => r.id === chosen);
  if (pinned && latest && (now < Date.parse(pinned.not_after) - CHOICE_ENDS_MS || Date.parse(latest.not_after) <= Date.parse(pinned.not_after))) return pinned;
  return latest ?? best(live);
}

export const ORDER_OPEN_STATES = ["queued", "presenting", "validating", "waiting_node"] as const;
export const orderIsOpen = (o: Pick<AcmeOrderRow, "state">): boolean => (ORDER_OPEN_STATES as readonly string[]).includes(o.state);

/** The orders of a card: its kind and the same names. A `test` order is staging and never moves a card's state. */
export function ordersOf(orders: readonly AcmeOrderRow[], target: CardTarget): AcmeOrderRow[] {
  const want = namesOf(target);
  return orders.filter((o) => o.kind === target.kind && o.purpose !== "test" && want.every((n) => o.names.includes(n)));
}

export type CardState = "valid" | "renewing" | "waiting_node" | "failing" | "revoking" | "revoked" | "expired" | "private_ca";

/**
 * The state word of a card (10.2). In order: a revocation of the served row that the CA has not answered; an order that waits for a node;
 * a latest order that failed; an order in progress; then, with no valid row, expired, revoked or the private CA (the zone's own CA serves,
 * 5.5); otherwise valid. `orders` are newest first, as `GET /acme/orders` gives them.
 */
export function cardState(rows: readonly CertificateRow[], orders: readonly AcmeOrderRow[], now: number, choice?: string): CardState {
  const chosen = chooseRow(rows, now, choice);
  if (chosen && revoking(chosen)) return "revoking";
  const open = orders.filter(orderIsOpen);
  if (open.some((o) => o.state === "waiting_node")) return "waiting_node";
  const latest = orders[0];
  if (latest && latest.state === "failed") return "failing";
  if (open.length > 0) return "renewing";
  if (chosen) return "valid";
  if (rows.some((r) => r.state === "active" && Date.parse(r.not_after) <= now)) return "expired";
  if (rows.some((r) => r.state === "revoked")) return "revoked";
  return "private_ca";
}

// ---- issuing ----------------------------------------------------------------------------------------------------------------------

export type IssueBlock = "acme_off" | "account_not_ready" | "order_open" | "auto_off" | "caa_not_seen" | "caa_ca" | "staging_not_ready" | null;

export const accountOf = (settings: Pick<AcmeSettings, "accounts">, ca: AcmeAccountCa): AcmeAccountView | undefined => settings.accounts.find((a) => a.ca === ca);

/** The CAA proof of 5.6 counts for 24 hours. */
export const CAA_FRESH_MS = 24 * 3_600_000;

/**
 * Why Issue (or Test) is not offered, the first reason, or null. The route names the same reasons (`acme_not_ready`, `order_open`, `auto_off`,
 * `caa_not_seen`, `caa_ca`); the page says them before the press. A test needs only the staging account (5.2) and is for a wildcard alone.
 */
export function issueBlock(args: {target: CardTarget; purpose: "issue" | "test"; settings: AcmeSettings; orders: readonly AcmeOrderRow[]; now: number}): IssueBlock {
  const {target, purpose, settings, orders, now} = args;
  if (purpose === "test") {
    if (target.kind !== "wildcard") return null; // The button is not drawn for a host; the caller never asks.
    return accountOf(settings, "letsencrypt_staging")?.state === "ready" ? (ordersOf(orders, target).some(orderIsOpen) ? "order_open" : null) : "staging_not_ready";
  }
  if (!settings.enabled) return "acme_off";
  if (accountOf(settings, settings.ca)?.state !== "ready") return "account_not_ready";
  if (ordersOf(orders, target).some(orderIsOpen)) return "order_open";
  if (target.kind === "panel" || target.kind === "admin") {
    if (settings.ca !== "letsencrypt") return "caa_ca";
    if (!(target.kind === "panel" ? settings.auto_panel : settings.auto_admin)) return "auto_off";
    // The panel's certificate names the claim host too, so the route asks for the proof of both (p6-ops 5.11).
    const hosts = settings.hosts.filter((h) => h.kind === target.kind || (target.kind === "panel" && h.kind === "claim"));
    const stale = (at: string | undefined) => at === undefined || now - Date.parse(at) > CAA_FRESH_MS;
    if (!hosts.some((h) => h.kind === target.kind) || hosts.some((h) => stale(h.caa_seen_at))) return "caa_not_seen";
  }
  return null;
}

/** The steps of 5.6 for one host: step 1 once the `letsencrypt` account is ready, step 2 once the worker saw step 1. */
export function hostSteps(host: AcmeHostView, settings: Pick<AcmeSettings, "accounts">): {showCaa: boolean; caaSeen: boolean; showCname: boolean} {
  const ready = accountOf(settings, "letsencrypt")?.state === "ready" && host.caa.length > 0;
  return {showCaa: ready, caaSeen: host.caa_seen_at !== undefined, showCname: ready && host.caa_seen_at !== undefined && host.cname !== undefined};
}

// ---- revoking and retiring -------------------------------------------------------------------------------------------------------

/** A row an admin can retire (P4's `admin_retire`: every active row of the three kinds, issued ones too, 3.2 item 5). */
export const canRetireRow = (row: Pick<CertificateRow, "kind" | "state">): boolean => row.state === "active" && isIssuableKind(row.kind);

/** A row an admin can ask to revoke: active, of the three kinds, with no revocation open (`revoke_open`). */
export const canRevokeRow = (row: CertificateRow): boolean => row.state === "active" && isIssuableKind(row.kind) && !revoking(row);

/**
 * The reasons a row accepts. An uploaded row is revoked at its own CA, so here it takes `key_compromise` only (`revoke_uploaded`); the others
 * are for an issued row. The order is the safest first: the reason that takes one row leads, and the compromise, which takes the whole holder, is last.
 */
export const revokeReasons = (row: Pick<CertificateRow, "source">): RevokeReason[] => (row.source === "uploaded" ? ["key_compromise"] : ["superseded", "cessation", "key_compromise"]);

/**
 * Every row the reason takes (5.5). `superseded` and `cessation` take the one issued row. `key_compromise` takes every active row, issued or
 * uploaded, whose key the same holder had: all `wildcard` rows of every zone, or all `panel` and `admin` rows together, because the two
 * hosts share the web intake key.
 */
export function revokeTakes(rows: readonly CertificateRow[], target: CertificateRow, reason: RevokeReason): CertificateRow[] {
  if (reason !== "key_compromise") return [target];
  const sameHolder = (r: CertificateRow) => (target.kind === "wildcard" ? r.kind === "wildcard" : r.kind === "panel" || r.kind === "admin");
  const taken = rows.filter((r) => r.state === "active" && sameHolder(r) && r.id !== target.id);
  return [target, ...taken];
}

/** What a retire leaves behind: another valid row of the same names (nothing changes for the serving), or none. */
export type RetireLeaves = "other_row" | "private_ca" | "host_without";
export function retireLeaves(rows: readonly CertificateRow[], target: CertificateRow, now: number): RetireLeaves {
  const alsoCovers = (r: CertificateRow) => r.id !== target.id && r.kind === target.kind && validNow(r, now) && target.names.every((n) => r.names.includes(n));
  if (rows.some(alsoCovers)) return "other_row";
  return target.kind === "wildcard" ? "private_ca" : "host_without";
}

/** Days from `now` to `at`, rounded down, negative once it has passed. */
export const daysTo = (at: string, now: number): number => Math.floor((Date.parse(at) - now) / 86_400_000);

/** How many of an order's nodes acked and how many were seen (5.3 steps 3 to 5), for the orders list. */
export function ackCounts(order: Pick<AcmeOrderRow, "nodes">): {total: number; acked: number; seen: number} {
  return {total: order.nodes.length, acked: order.nodes.filter((n) => n.acked_at !== undefined).length, seen: order.nodes.filter((n) => n.seen_at !== undefined).length};
}
