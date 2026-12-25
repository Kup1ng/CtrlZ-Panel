import type {WebHostView} from "@ctrlz/api-client/admin/hooks/domain.ts";
import type {AcmeAccountView, AcmeHostView, AcmeSettings, CertificateRow} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {describe, expect, it} from "vitest";

import {cardState, chooseRow, covers, rowBelongs, type CardTarget} from "./certParts.ts";
import {caaState, chosenId, cnameState, parseCaa, renewalOf, servedHostsOf, servedIds, setupDone, setupHostsOf, switchBlock} from "./webParts.ts";

// p6-ops 5.11: what the panel and admin cards decide. Each case names the mutation it catches.

const NOW = Date.parse("2026-12-04T10:00:00Z");
const PANEL = "panel.example.ir";
const CLAIM = "verify.example.ir";
const ADMIN = "admin.example.ir";
const panelTarget: CardTarget = {id: "panel", kind: "panel", key: "panel", name: PANEL};

let seq = 0;
const row = (over: Partial<CertificateRow> = {}): CertificateRow => ({
  id: `r${String(++seq).padStart(3, "0")}`,
  kind: "panel",
  source: "issued",
  state: "active",
  names: [PANEL, CLAIM],
  not_before: "2026-11-01T00:00:00Z",
  not_after: "2027-01-30T00:00:00Z",
  created_at: "2026-11-01T00:00:00Z",
  renew_at: "2026-12-16T00:00:00Z",
  ...over,
});
const account = (state: AcmeAccountView["state"]): AcmeAccountView => ({ca: "letsencrypt", state, accepted: state === "ready", deactivate_requested: false, eab_set: false});
const host = (kind: AcmeHostView["kind"], name: string, over: Partial<AcmeHostView> = {}): AcmeHostView => ({
  kind,
  host: name,
  caa: ['CAA 0 issuewild ";"'],
  caa_seen_at: "2026-12-04T09:00:00Z",
  cname_seen_at: "2026-12-04T09:00:00Z",
  ...over,
});
const settings = (over: Partial<AcmeSettings> = {}): AcmeSettings => ({
  enabled: true,
  ca: "letsencrypt",
  auto_panel: true,
  auto_admin: true,
  accounts: [account("ready")],
  hosts: [host("panel", PANEL), host("claim", CLAIM), host("admin", ADMIN)],
  ...over,
});
const served = (kind: WebHostView["kind"], name: string, why: WebHostView["served"]["why"], id?: string): WebHostView => ({kind, host: name, served: {why, certificate_id: id}});

describe("hosts of a certificate", () => {
  // Mutation: the claim page goes to the admin's card, or to no card.
  it("puts the claim page on the panel's certificate", () => {
    const views = [served("panel", PANEL, "issued"), served("claim", CLAIM, "issued"), served("admin", ADMIN, "outside")];
    expect(servedHostsOf(views, "panel").map((v) => v.kind)).toEqual(["panel", "claim"]);
    expect(servedHostsOf(views, "admin").map((v) => v.kind)).toEqual(["admin"]);
    expect(servedHostsOf(undefined, "admin")).toEqual([]);
    expect(setupHostsOf(settings(), "panel").map((h) => h.host)).toEqual([PANEL, CLAIM]);
  });
});

describe("the owner's choice", () => {
  // Mutation: only the served side is read, so a choice the apply step has not installed yet offers no way back.
  it("is read from what is served and from what waits", () => {
    expect(chosenId([served("panel", PANEL, "chosen", "a")])).toBe("a");
    expect(chosenId([{...served("panel", PANEL, "issued", "b"), waiting: {why: "chosen", certificate_id: "c"}}])).toBe("c");
    expect(chosenId([served("panel", PANEL, "issued", "b"), served("claim", CLAIM, "uploaded", "d")])).toBeUndefined();
    expect([...servedIds([served("panel", PANEL, "chosen", "a"), served("claim", CLAIM, "outside")])]).toEqual(["a"]);
  });

  // Mutation: chooseRow ignores the choice (the renewal would be shown as served), or honours it to its last second.
  it("wins over a later certificate until its last 72 hours", () => {
    const issued = row({id: "i", not_after: "2027-02-01T00:00:00Z"});
    const mine = row({id: "u", source: "uploaded", not_after: "2026-12-20T00:00:00Z"});
    expect(chooseRow([issued, mine], NOW, "u")?.id).toBe("u");
    expect(chooseRow([issued, mine], NOW)?.id).toBe("i");
    expect(chooseRow([issued, mine], Date.parse("2026-12-17T01:00:00Z"), "u")?.id).toBe("i");
    // With nothing that ends later it stays to the end.
    expect(chooseRow([mine], Date.parse("2026-12-19T00:00:00Z"), "u")?.id).toBe("u");
    // Mutation: a chosen row with an open revocation is still shown as the one in force.
    expect(chooseRow([issued, {...mine, revocation: {reason: "key_compromise"}}], NOW, "u")?.id).toBe("i");
    expect(cardState([{...mine, revocation: {reason: "key_compromise"}}], [], NOW, "u")).toBe("revoking");
  });
});

describe("names of a row", () => {
  // Mutation: an uploaded wildcard certificate of the hosts' domain has no card, or one of another domain covers the host.
  it("covers a host by the name or by a wildcard in place of its first label only", () => {
    expect(covers([PANEL], PANEL)).toBe(true);
    expect(covers(["*.example.ir"], PANEL)).toBe(true);
    expect(covers(["*.example.ir"], "a.panel.example.ir")).toBe(false);
    expect(covers(["*.other.ir"], PANEL)).toBe(false);
    expect(rowBelongs(row({names: ["*.example.ir"]}), panelTarget)).toBe(true);
    expect(rowBelongs(row({names: [CLAIM]}), panelTarget)).toBe(false);
  });
});

describe("next renewal", () => {
  const args = (rows: CertificateRow[], over: Partial<Parameters<typeof renewalOf>[0]> = {}) => ({kind: "panel" as const, settings: settings(), rows, hosts: [PANEL, CLAIM], chosen: undefined, now: NOW, ...over});

  // Mutation: the earliest point is taken, so the page promises an order the planner will not make.
  it("is the latest renewal point of the rows that cover every host", () => {
    const early = row({renew_at: "2026-12-10T00:00:00Z"});
    const late = row({renew_at: "2026-12-16T00:00:00Z"});
    expect(renewalOf(args([early, late]))).toEqual({state: "at", at: "2026-12-16T00:00:00.000Z"});
  });

  // Mutation: the claim host is not asked for, so a certificate of the panel alone is said to put the order off.
  it("is due while no row covers the claim page too, and while the only row is the chosen one", () => {
    expect(renewalOf(args([row({names: [PANEL]})]))).toEqual({state: "due"});
    const mine = row({source: "uploaded", renew_at: undefined, not_after: "2027-06-01T00:00:00Z"});
    expect(renewalOf(args([mine], {chosen: mine.id}))).toEqual({state: "due"});
  });

  // Mutation: an uploaded row has no point and is read as never renewed, or as due at once.
  it("renews an uploaded row at half of its lifetime", () => {
    const mine = row({source: "uploaded", renew_at: undefined, not_before: "2026-12-01T00:00:00Z", not_after: "2027-03-01T00:00:00Z"});
    expect(renewalOf(args([mine]))).toEqual({state: "at", at: "2027-01-15T00:00:00.000Z"});
  });

  // Mutation: the switches are not read, and a date is promised that nothing will keep.
  it("says that nothing renews while a switch or ACME is off", () => {
    expect(renewalOf(args([row()], {settings: settings({auto_panel: false})}))).toEqual({state: "auto_off"});
    expect(renewalOf(args([row()], {settings: settings({enabled: false})}))).toEqual({state: "acme_off"});
    expect(renewalOf(args([row({kind: "admin", names: [ADMIN]})], {kind: "admin", hosts: [ADMIN], settings: settings({auto_panel: false})})).state).toBe("at");
  });

  it("ignores a row that has ended, that is retired or whose revocation is open", () => {
    expect(renewalOf(args([row({not_after: "2026-12-04T00:00:00Z"})])).state).toBe("due");
    expect(renewalOf(args([row({state: "retired"})])).state).toBe("due");
    expect(renewalOf(args([row({revocation: {reason: "superseded"}})])).state).toBe("due");
  });
});

describe("records", () => {
  // Mutation: the value keeps its quotes, which a registrar's form would store as part of the value.
  it("splits a CAA record into the fields of a registrar's form", () => {
    expect(parseCaa('CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=https://acme.example/acct/1"')).toEqual({
      flag: "0",
      tag: "issue",
      value: "letsencrypt.org; validationmethods=dns-01; accounturi=https://acme.example/acct/1",
    });
    expect(parseCaa('CAA 0 issuewild ";"')).toEqual({flag: "0", tag: "issuewild", value: ";"});
    expect(parseCaa("something else")).toBeNull();
  });

  // Mutation: a sighting of last week is shown as good while the switch refuses it.
  it("reads a CAA sighting older than a day as stale", () => {
    expect(caaState(undefined, NOW)).toBe("not_seen");
    expect(caaState("2026-12-04T09:00:00Z", NOW)).toBe("seen");
    expect(caaState("2026-12-03T09:00:00Z", NOW)).toBe("stale");
  });

  // Mutation: the switch of the panel opens without the claim page's record, which the route refuses.
  it("keeps a switch closed until every host of its certificate is seen", () => {
    expect(switchBlock("panel", settings(), NOW)).toBeNull();
    const noClaim = settings({hosts: [host("panel", PANEL), host("claim", CLAIM, {caa_seen_at: undefined}), host("admin", ADMIN)]});
    expect(switchBlock("panel", noClaim, NOW)).toEqual({why: "caa_not_seen", hosts: [CLAIM]});
    expect(switchBlock("admin", noClaim, NOW)).toBeNull();
    expect(switchBlock("panel", settings({ca: "zerossl"}), NOW)).toEqual({why: "caa_ca"});
    const fresh = settings({accounts: [account("terms")], hosts: [host("admin", ADMIN, {caa: [], caa_seen_at: undefined})]});
    expect(switchBlock("admin", fresh, NOW)).toEqual({why: "needs_account"});
  });

  // Mutation: the setup folds away while a CNAME is still missing.
  it("is done only with every record seen and the switch on", () => {
    expect(setupDone("panel", settings(), NOW)).toBe(true);
    expect(setupDone("panel", settings({auto_panel: false}), NOW)).toBe(false);
    expect(setupDone("panel", settings({hosts: [host("panel", PANEL), host("claim", CLAIM, {cname_seen_at: undefined})]}), NOW)).toBe(false);
    expect(setupDone("admin", settings({hosts: []}), NOW)).toBe(false);
  });
});

describe("the CNAME mark", () => {
  // Catches: a stray CNAME shown as not seen, after which the owner removes the CAA records while it still stands.
  it("keeps another name apart from none", () => {
    expect(cnameState({})).toBe("not_seen");
    expect(cnameState({cname_other: true})).toBe("other");
    expect(cnameState({cname_seen_at: "2026-12-24T00:00:00Z"})).toBe("seen");
  });
});
