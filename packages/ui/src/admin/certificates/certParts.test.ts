import type {AcmeAccountView, AcmeOrderRow, AcmeSettings, CertificateRow} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {describe, expect, it} from "vitest";

import {
  accountOf,
  ackCounts,
  canRetireRow,
  canRevokeRow,
  cardState,
  cardTargets,
  chooseRow,
  hostSteps,
  issueBlock,
  namesOf,
  orderIsOpen,
  ordersOf,
  retireLeaves,
  revokeReasons,
  revokeTakes,
  rowBelongs,
  zoneNames,
  type CardTarget,
} from "./certParts.ts";

// p6-ops 5.1 to 5.6 and 10.2: the cards of the Certificates page, what Issue and Revoke may do, and what the confirms must name.

const NOW = Date.parse("2026-12-04T10:00:00Z");
const ZONE = "dns.example.ir";
const wildcardTarget: CardTarget = {id: "wildcard", kind: "wildcard", key: "wildcard", name: ZONE};
const panelTarget: CardTarget = {id: "panel", kind: "panel", key: "panel", name: "panel.example.ir"};

let seq = 0;
const cert = (over: Partial<CertificateRow> = {}): CertificateRow => ({
  id: `c${String(++seq).padStart(3, "0")}`,
  kind: "wildcard",
  source: "issued",
  state: "active",
  names: zoneNames(ZONE),
  not_before: "2026-11-01T00:00:00Z",
  not_after: "2027-02-01T00:00:00Z",
  created_at: "2026-11-01T00:00:00Z",
  ...over,
});
const order = (over: Partial<AcmeOrderRow> = {}): AcmeOrderRow => ({
  id: `o${String(++seq).padStart(3, "0")}`,
  kind: "wildcard",
  purpose: "renew",
  names: zoneNames(ZONE),
  state: "done",
  created_at: "2026-12-01T00:00:00Z",
  nodes: [],
  ...over,
});
const account = (ca: AcmeAccountView["ca"], state: AcmeAccountView["state"] = "ready"): AcmeAccountView => ({ca, state, accepted: state === "ready", deactivate_requested: false, eab_set: false});
const settings = (over: Partial<AcmeSettings> = {}): AcmeSettings => ({
  enabled: true,
  ca: "letsencrypt",
  auto_panel: true,
  auto_admin: true,
  accounts: [account("letsencrypt"), account("letsencrypt_staging"), account("zerossl", "new")],
  hosts: [
    {kind: "panel", host: "panel.example.ir", caa: ["CAA 0 issue"], caa_seen_at: "2026-12-04T09:00:00Z", cname: {name: "_acme-challenge.panel.example.ir", target: "_acme-challenge.dns.example.ir"}},
    {kind: "admin", host: "admin.example.ir", caa: ["CAA 0 issue"]},
  ],
  ...over,
});

describe("cards", () => {
  it("makes a wildcard card for the live zone, one for the ending zone while its transition runs, and one per host that is set", () => {
    const domain = {dns_zone: ZONE, prev_dns_zone: "dns.old.ir", transition_until: "2026-12-20T00:00:00Z", panel_host: "panel.example.ir", admin_host: "admin.example.ir"};
    expect(cardTargets(domain, NOW).map((c) => c.key)).toEqual(["wildcard", "wildcard_prev", "panel", "admin"]);
    // Once the transition has ended the old zone has no card, and with no host there is no card for it.
    expect(cardTargets({...domain, transition_until: "2026-12-04T10:00:00Z", admin_host: undefined}, NOW).map((c) => c.key)).toEqual(["wildcard", "panel"]);
    expect(cardTargets({}, NOW)).toEqual([]);
  });

  it("names the three names of a zone's certificate and the one of a host", () => {
    expect(namesOf(wildcardTarget)).toEqual([ZONE, `*.${ZONE}`, `*.verify.${ZONE}`]);
    expect(namesOf(panelTarget)).toEqual(["panel.example.ir"]);
  });

  it("gives a row to a card only when its kind and every name fit", () => {
    expect(rowBelongs(cert(), wildcardTarget)).toBe(true);
    expect(rowBelongs(cert({names: [ZONE, `*.${ZONE}`]}), wildcardTarget)).toBe(false);
    expect(rowBelongs(cert({kind: "panel", names: ["panel.example.ir"]}), wildcardTarget)).toBe(false);
    expect(rowBelongs(cert({kind: "panel", names: ["panel.example.ir"]}), panelTarget)).toBe(true);
  });
});

describe("Choose", () => {
  it("picks the valid active row with the latest end, whatever its source", () => {
    const issued = cert({not_after: "2027-02-01T00:00:00Z"});
    const uploaded = cert({source: "uploaded", not_after: "2027-06-01T00:00:00Z"});
    expect(chooseRow([issued, uploaded], NOW)?.id).toBe(uploaded.id);
  });
  it("breaks a tie by the newest id, and ignores a row that has not started, has ended, or is not active", () => {
    const a = cert({id: "a"});
    const b = cert({id: "b"});
    expect(chooseRow([a, b], NOW)?.id).toBe("b");
    expect(chooseRow([cert({not_before: "2026-12-05T00:00:00Z"}), cert({not_after: "2026-12-04T10:00:00Z"}), cert({state: "retired"}), cert({state: "revoked"})], NOW)).toBeNull();
  });
  it("picks a row with an open revocation only when there is no other", () => {
    const revoking = cert({not_after: "2027-08-01T00:00:00Z", revocation: {reason: "superseded"}});
    const plain = cert({not_after: "2027-01-01T00:00:00Z"});
    expect(chooseRow([revoking, plain], NOW)?.id).toBe(plain.id);
    expect(chooseRow([revoking], NOW)?.id).toBe(revoking.id);
    // A revocation the CA has answered no longer holds the row back.
    const answered = cert({not_after: "2027-08-01T00:00:00Z", revocation: {reason: "superseded", done_at: "2026-12-03T00:00:00Z"}});
    expect(chooseRow([answered, plain], NOW)?.id).toBe(answered.id);
  });
});

describe("the state of a card", () => {
  it("is valid with a row and no order trouble", () => expect(cardState([cert()], [order()], NOW)).toBe("valid"));
  it("is renewing while an order is open, and waiting for a node when one is", () => {
    expect(cardState([cert()], [order({state: "validating"})], NOW)).toBe("renewing");
    expect(cardState([cert()], [order({state: "waiting_node"}), order({state: "validating"})], NOW)).toBe("waiting_node");
  });
  it("is failing when the newest order failed, even with a valid row still serving", () => {
    expect(cardState([cert()], [order({state: "failed"}), order()], NOW)).toBe("failing");
    // A failed order older than a good one is history.
    expect(cardState([cert()], [order(), order({state: "failed"})], NOW)).toBe("valid");
  });
  it("is revoking while the served row's revocation has no answer, and not after it", () => {
    expect(cardState([cert({revocation: {reason: "key_compromise"}})], [], NOW)).toBe("revoking");
    expect(cardState([cert({revocation: {reason: "key_compromise", done_at: "2026-12-03T00:00:00Z"}})], [], NOW)).toBe("valid");
  });
  it("falls to expired, revoked or the private CA when no row is valid, in that order", () => {
    expect(cardState([cert({not_after: "2026-12-01T00:00:00Z"})], [], NOW)).toBe("expired");
    expect(cardState([cert({state: "revoked"})], [], NOW)).toBe("revoked");
    expect(cardState([cert({state: "revoked"}), cert({not_after: "2026-12-01T00:00:00Z"})], [], NOW)).toBe("expired");
    expect(cardState([], [], NOW)).toBe("private_ca");
    expect(cardState([cert({state: "retired"})], [], NOW)).toBe("private_ca");
  });
  it("lets a staging test order touch nothing", () => {
    const target = wildcardTarget;
    const orders = [order({purpose: "test", state: "failed"}), order()];
    expect(cardState([cert()], ordersOf(orders, target), NOW)).toBe("valid");
  });
});

describe("orders of a card", () => {
  it("keeps the orders of the card's kind and names and drops tests", () => {
    const mine = order();
    const other = order({kind: "panel", names: ["panel.example.ir"]});
    const test = order({purpose: "test"});
    expect(ordersOf([mine, other, test], wildcardTarget)).toEqual([mine]);
  });
  it("counts an order open until it is done or failed", () => {
    expect((["queued", "presenting", "validating", "waiting_node"] as const).every((state) => orderIsOpen({state}))).toBe(true);
    expect(orderIsOpen({state: "done"})).toBe(false);
    expect(orderIsOpen({state: "failed"})).toBe(false);
  });
  it("counts the nodes that acked and the ones the hub saw", () => {
    expect(ackCounts({nodes: [{node_id: "1", name: "a", acked_at: "x", seen_at: "y"}, {node_id: "2", name: "b", acked_at: "x"}, {node_id: "3", name: "c"}]})).toEqual({total: 3, acked: 2, seen: 1});
  });
});

describe("Issue and Test", () => {
  const base = {settings: settings(), orders: [] as AcmeOrderRow[], now: NOW};
  it("is open for a wildcard when issuing is on and the chosen CA's account is ready", () => expect(issueBlock({...base, target: wildcardTarget, purpose: "issue"})).toBeNull());
  it("is blocked first by the switch, then by the account, then by an open order", () => {
    expect(issueBlock({...base, target: wildcardTarget, purpose: "issue", settings: settings({enabled: false})})).toBe("acme_off");
    expect(issueBlock({...base, target: wildcardTarget, purpose: "issue", settings: settings({ca: "zerossl"})})).toBe("account_not_ready");
    expect(issueBlock({...base, target: wildcardTarget, purpose: "issue", orders: [order({state: "queued"})]})).toBe("order_open");
  });
  it("lets a test run on the staging account alone, whatever the chosen CA and the switch say", () => {
    expect(issueBlock({...base, target: wildcardTarget, purpose: "test", settings: settings({enabled: false, ca: "zerossl"})})).toBeNull();
    expect(accountOf(settings(), "letsencrypt_staging")?.state).toBe("ready");
    const noStaging = settings({accounts: [account("letsencrypt"), account("letsencrypt_staging", "terms")]});
    expect(issueBlock({...base, target: wildcardTarget, purpose: "test", settings: noStaging})).toBe("staging_not_ready");
  });
  it("holds a host until it is Let's Encrypt, its switch is on and the CAA records were seen in the last day", () => {
    expect(issueBlock({...base, target: panelTarget, purpose: "issue"})).toBeNull();
    expect(issueBlock({...base, target: panelTarget, purpose: "issue", settings: settings({ca: "zerossl", accounts: [account("zerossl"), account("letsencrypt_staging")]})})).toBe("caa_ca");
    expect(issueBlock({...base, target: panelTarget, purpose: "issue", settings: settings({auto_panel: false})})).toBe("auto_off");
    const stale = settings();
    stale.hosts[0] = {...stale.hosts[0]!, caa_seen_at: "2026-12-03T09:59:59Z"};
    expect(issueBlock({...base, target: panelTarget, purpose: "issue", settings: stale})).toBe("caa_not_seen");
    // The admin host in the fixture has no `caa_seen_at` at all.
    expect(issueBlock({...base, target: {...panelTarget, id: "admin", kind: "admin", key: "admin", name: "admin.example.ir"}, purpose: "issue"})).toBe("caa_not_seen");
  });
  it("shows step 1 once the account is ready and step 2 only after step 1 was seen", () => {
    const s = settings();
    expect(hostSteps(s.hosts[0]!, s)).toEqual({showCaa: true, caaSeen: true, showCname: true});
    expect(hostSteps(s.hosts[1]!, s)).toEqual({showCaa: true, caaSeen: false, showCname: false});
    const notReady = settings({accounts: [account("letsencrypt", "terms")]});
    expect(hostSteps(notReady.hosts[0]!, notReady)).toEqual({showCaa: false, caaSeen: true, showCname: false});
  });
});

describe("Revoke", () => {
  it("offers every reason on an issued row and key compromise alone on an uploaded one", () => {
    expect(revokeReasons({source: "issued"})).toEqual(["superseded", "cessation", "key_compromise"]);
    expect(revokeReasons({source: "uploaded"})).toEqual(["key_compromise"]);
  });
  it("takes one row for superseded and cessation", () => {
    const rows = [cert(), cert()];
    expect(revokeTakes(rows, rows[0]!, "superseded")).toEqual([rows[0]]);
    expect(revokeTakes(rows, rows[0]!, "cessation")).toEqual([rows[0]]);
  });
  it("takes every active wildcard row of every zone for a compromise, the target first, and no host row", () => {
    const target = cert();
    const second = cert({source: "uploaded"});
    const oldZone = cert({names: zoneNames("dns.old.ir")});
    const panel = cert({kind: "panel", names: ["panel.example.ir"]});
    const retired = cert({state: "retired"});
    expect(revokeTakes([target, second, oldZone, panel, retired], target, "key_compromise").map((r) => r.id)).toEqual([target.id, second.id, oldZone.id]);
  });
  it("takes the panel and admin rows together for a compromise of either, and no wildcard", () => {
    const panel = cert({kind: "panel", names: ["panel.example.ir"]});
    const admin = cert({kind: "admin", names: ["admin.example.ir"]});
    const wildcard = cert();
    expect(revokeTakes([panel, admin, wildcard], admin, "key_compromise").map((r) => r.id)).toEqual([admin.id, panel.id]);
  });
  it("refuses a row that is not active, is of another kind, or already has a revocation open", () => {
    expect(canRevokeRow(cert())).toBe(true);
    expect(canRevokeRow(cert({state: "retired"}))).toBe(false);
    expect(canRevokeRow(cert({kind: "zone_ca"}))).toBe(false);
    expect(canRevokeRow(cert({revocation: {reason: "superseded"}}))).toBe(false);
    expect(canRevokeRow(cert({revocation: {reason: "superseded", done_at: "2026-12-01T00:00:00Z"}}))).toBe(true);
  });
});

describe("Retire", () => {
  it("is for any active row of the three kinds, issued ones too", () => {
    expect(canRetireRow(cert({source: "issued"}))).toBe(true);
    expect(canRetireRow(cert({source: "uploaded"}))).toBe(true);
    expect(canRetireRow(cert({state: "retired"}))).toBe(false);
    expect(canRetireRow(cert({kind: "node_ca"}))).toBe(false);
  });
  it("says what is left: another valid row, the private CA for a zone, or a host with no row", () => {
    const target = cert();
    const other = cert({not_after: "2027-05-01T00:00:00Z"});
    expect(retireLeaves([target, other], target, NOW)).toBe("other_row");
    expect(retireLeaves([target], target, NOW)).toBe("private_ca");
    // A row that has ended, or one that does not cover all the names, is not "another row".
    expect(retireLeaves([target, cert({not_after: "2026-12-01T00:00:00Z"}), cert({names: [ZONE]})], target, NOW)).toBe("private_ca");
    const host = cert({kind: "admin", names: ["admin.example.ir"]});
    expect(retireLeaves([host], host, NOW)).toBe("host_without");
  });
});
