import {describe, expect, it} from "vitest";

import {UPLOAD_CHUNK_BYTES} from "../admin/hooks/opsTypes.ts";
import {certRowFixture, iso, DAY} from "./opsFixtures.ts";
import type {MockCall, MockKey} from "./mock.ts";
import {createOpsMock, mockApply, mockWebHosts} from "./opsMock.ts";

// The mock of the P6 operations routes (p6-ops 10.1): every refusal the document names that a page shows, and the rules a page leans on. If
// the mock stops refusing, the e2e specs would pass against a server that does not exist.

const call = (method: string, pathname: string, body?: unknown, query = ""): MockCall => ({method, path: pathname, query: new URLSearchParams(query), body, headers: {}, pageUrl: "https://admin.example.ir/fa/updates"});

function mock(over: Parameters<typeof createOpsMock>[0] = {}) {
  const m = createOpsMock(over);
  const send = async (key: MockKey, c: MockCall) => {
    const [method, template] = key.split(" ") as [string, string];
    const handler = m.handlers[key];
    expect(handler, `${method} ${template} has no handler`).toBeDefined();
    const reply = await handler!(c, undefined as never);
    return {status: reply.status ?? 200, body: reply.body as Record<string, unknown> | undefined};
  };
  return {...m, send};
}
const code = (body: unknown) => (body as {code: string}).code;

describe("updates", () => {
  it("has no switch and no fetch for the certificate class, and no fetch for a class with no online source", async () => {
    const m = mock();
    expect(code((await m.send("PUT /updates/{class}", call("PUT", "/updates/certificate", {enabled: false}))).body)).toBe("class_fixed");
    expect(code((await m.send("POST /updates/{class}:fetch", call("POST", "/updates/certificate:fetch"))).body)).toBe("class_offline_only");
    expect(code((await m.send("POST /updates/{class}:fetch", call("POST", "/updates/unbound:fetch"))).body)).toBe("class_offline_only");
    expect((await m.send("POST /updates/{class}:fetch", call("POST", "/updates/geoip:fetch"))).status).toBe(202);
    expect((await m.send("PUT /updates/{class}", call("PUT", "/updates/nothing", {enabled: true}))).status).toBe(404);
  });
  it("turns a class off and back on", async () => {
    const m = mock();
    await m.send("PUT /updates/{class}", call("PUT", "/updates/geoip", {enabled: false}));
    expect(m.state.updates.find((u) => u.class === "geoip")).toMatchObject({enabled: false, state: "off"});
    await m.send("PUT /updates/{class}", call("PUT", "/updates/geoip", {enabled: true}));
    expect(m.state.updates.find((u) => u.class === "geoip")?.state).toBe("ok");
  });
  it("asks for the fresh code only while the window is closed", async () => {
    const m = mock({freshRequired: true});
    const first = await m.send("POST /updates/{class}:fetch", call("POST", "/updates/geoip:fetch"));
    expect([first.status, code(first.body)]).toEqual([403, "totp_fresh_required"]);
    await m.send("POST /auth/totp/fresh", call("POST", "/auth/totp/fresh"));
    expect((await m.send("POST /updates/{class}:fetch", call("POST", "/updates/geoip:fetch"))).status).toBe(202);
    expect(m.state.writes).toEqual(["POST /updates/{class}:fetch"]);
  });
});

describe("bundles", () => {
  const find = (m: ReturnType<typeof mock>, kind: string, state: string) => m.state.bundles.find((b) => b.kind === kind && b.state === state)!;
  it("activates a staged row, demotes the active one, and refuses a row that is already active or failed", async () => {
    const m = mock();
    const staged = find(m, "xray", "staged");
    const active = find(m, "xray", "active");
    expect((await m.send("POST /bundles/{id}:activate", call("POST", `/bundles/${staged.id}:activate`))).status).toBe(202);
    expect(staged.state).toBe("active");
    expect(active.state).toBe("previous");
    expect(code((await m.send("POST /bundles/{id}:activate", call("POST", `/bundles/${staged.id}:activate`))).body)).toBe("bundle_state");
    expect(code((await m.send("POST /bundles/{id}:activate", call("POST", `/bundles/${find(m, "os_debs", "failed").id}:activate`))).body)).toBe("bundle_state");
  });
  // O13-r2-1 and -2: the real route refuses a data kind with 422 kind_refused (checked first) and a previous row with 409 bundle_state.
  it("refuses :activate for a data kind (422 kind_refused) and for a previous row (409 bundle_state), as the route does", async () => {
    const m = mock();
    const data = await m.send("POST /bundles/{id}:activate", call("POST", `/bundles/${find(m, "geoip", "previous").id}:activate`));
    expect(data.status).toBe(422);
    expect(code(data.body)).toBe("kind_refused");
    const dataActive = await m.send("POST /bundles/{id}:activate", call("POST", `/bundles/${find(m, "dnsroot", "active").id}:activate`));
    expect(dataActive.status).toBe(422);
    // A previous row of a binary kind is refused on its state.
    const xray = find(m, "xray", "active");
    xray.state = "previous";
    const previous = await m.send("POST /bundles/{id}:activate", call("POST", `/bundles/${xray.id}:activate`));
    expect(previous.status).toBe(409);
    expect(code(previous.body)).toBe("bundle_state");
    expect(m.state.writes).toEqual([]);
  });
  it("rolls back a kind with an importer, and refuses any other kind", async () => {
    const m = mock();
    const geoip = find(m, "geoip", "active");
    expect((await m.send("POST /bundles/{id}:rollback", call("POST", `/bundles/${geoip.id}:rollback`))).status).toBe(202);
    expect(geoip.state).toBe("previous");
    expect(find(m, "geoip", "active").version).toBe(10);
    expect(code((await m.send("POST /bundles/{id}:rollback", call("POST", `/bundles/${find(m, "xray", "active").id}:rollback`))).body)).toBe("kind_refused");
    expect((await m.send("POST /bundles/{id}:rollback", call("POST", `/bundles/${find(m, "xray", "active").id}:rollback`))).status).toBe(422);
  });
  // Catches a mock that answers a failed rollback with a refusal the server cannot give, or that moves rows anyway.
  it("takes a rollback that will fail, moves no row and says so on the class, not as its error", async () => {
    const m = mock({rollbackFails: true});
    const geoip = find(m, "geoip", "active");
    expect((await m.send("POST /bundles/{id}:rollback", call("POST", `/bundles/${geoip.id}:rollback`))).status).toBe(202);
    expect(geoip.state).toBe("active");
    const cls = m.state.updates.find((u) => u.class === "geoip");
    expect(cls?.rollback_error).toBe("files_missing");
    expect(cls?.last_error).toBeUndefined();
  });
  // Catches a mock that shows a running rollback as failed, or takes a second one of the kind, which the route refuses.
  it("shows a running rollback as running and refuses a second one", async () => {
    const m = mock({rollbackRuns: true});
    const geoip = find(m, "geoip", "active");
    const rollback = () => m.send("POST /bundles/{id}:rollback", call("POST", `/bundles/${geoip.id}:rollback`));
    expect((await rollback()).status).toBe(202);
    const cls = m.state.updates.find((u) => u.class === "geoip");
    expect([cls?.rollback_running, cls?.rollback_error, geoip.state]).toEqual([true, undefined, "active"]);
    const second = await rollback();
    expect([second.status, code(second.body)]).toEqual([409, "rollback_open"]);
  });
  it("lists by kind and pages", async () => {
    const m = mock();
    const all = (await m.send("GET /bundles", call("GET", "/bundles"))).body as {items: unknown[]};
    const geo = (await m.send("GET /bundles", call("GET", "/bundles", undefined, "kind=geoip"))).body as {items: {kind: string}[]};
    expect(geo.items.map((b) => b.kind)).toEqual(["geoip", "geoip"]);
    expect(all.items.length).toBe(m.state.bundles.length);
    const paged = (await m.send("GET /bundles", call("GET", "/bundles", undefined, "limit=2"))).body as {items: unknown[]; next_cursor?: string};
    expect([paged.items.length, paged.next_cursor]).toEqual([2, "2"]);
  });
});

describe("the page upload", () => {
  const SHA = "c".repeat(64);
  async function open(m: ReturnType<typeof mock>, size: number) {
    const made = await m.send("POST /bundle-uploads", call("POST", "/bundle-uploads", {size_bytes: size, sha256: SHA}));
    return made;
  }
  it("takes 1 byte to 256 MiB and nothing else", async () => {
    expect((await open(mock(), 0)).status).toBe(422);
    const big = await open(mock(), 268_435_457);
    expect(big.status).toBe(413);
    expect(code(big.body)).toBe("upload_too_large");
    const ok = await open(mock(), 268_435_456);
    expect(ok.status).toBe(201);
    expect(ok.body).toMatchObject({chunk_bytes: UPLOAD_CHUNK_BYTES});
  });
  it("allows one open upload and sends chunks in order, refusing a finish before the last", async () => {
    const m = mock();
    const {body} = await open(m, 2 * UPLOAD_CHUNK_BYTES + 1);
    const id = (body as {id: string}).id;
    expect(code((await open(m, 5)).body)).toBe("upload_open");
    expect(code((await m.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", `/bundle-uploads/${id}/chunks/1`))).body)).toBe("chunk_order");
    expect((await m.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", `/bundle-uploads/${id}/chunks/0`))).body).toEqual({next_chunk: 1});
    expect(code((await m.send("POST /bundle-uploads/{id}:finish", call("POST", `/bundle-uploads/${id}:finish`))).body)).toBe("chunk_order");
    await m.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", `/bundle-uploads/${id}/chunks/1`));
    await m.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", `/bundle-uploads/${id}/chunks/2`));
    expect((await m.send("POST /bundle-uploads/{id}:finish", call("POST", `/bundle-uploads/${id}:finish`))).status).toBe(202);
    expect(m.state.chunks).toEqual([0, 1, 2]);
  });
  it("answers another admin's or a missing upload as not found, and lets one be cancelled", async () => {
    const m = mock();
    expect((await m.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", "/bundle-uploads/nope/chunks/0"))).status).toBe(404);
    const id = ((await open(m, 5)).body as {id: string}).id;
    expect((await m.send("DELETE /bundle-uploads/{id}", call("DELETE", `/bundle-uploads/${id}`))).status).toBe(204);
    expect((await m.send("GET /bundle-uploads", call("GET", "/bundle-uploads"))).status).toBe(204);
  });
  it("shows a finished upload as received, then as taken with its bundle, or as failed with the code", async () => {
    const m = mock();
    const id = ((await open(m, 5)).body as {id: string}).id;
    await m.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", `/bundle-uploads/${id}/chunks/0`));
    await m.send("POST /bundle-uploads/{id}:finish", call("POST", `/bundle-uploads/${id}:finish`));
    expect(((await m.send("GET /bundle-uploads", call("GET", "/bundle-uploads"))).body as {state: string}).state).toBe("received");
    const taken = (await m.send("GET /bundle-uploads", call("GET", "/bundle-uploads"))).body as {state: string; bundle_id?: string};
    expect(taken.state).toBe("taken");
    expect(m.state.bundles.some((b) => b.id === taken.bundle_id)).toBe(true);

    const bad = mock({uploadError: "signature"});
    const badId = ((await open(bad, 5)).body as {id: string}).id;
    await bad.send("PUT /bundle-uploads/{id}/chunks/{n}", call("PUT", `/bundle-uploads/${badId}/chunks/0`));
    await bad.send("POST /bundle-uploads/{id}:finish", call("POST", `/bundle-uploads/${badId}:finish`));
    await bad.send("GET /bundle-uploads", call("GET", "/bundle-uploads"));
    expect((await bad.send("GET /bundle-uploads", call("GET", "/bundle-uploads"))).body).toMatchObject({state: "failed", error_code: "signature"});
  });
});

describe("a node's bundles", () => {
  it("asks a node to fetch a staged bundle, and refuses an unfetchable kind, an unknown version and an inactive node", async () => {
    const m = mock({inactiveNodes: ["n-off"]});
    const ask = (id: string, kind: string, version: number) => m.send("POST /nodes/{id}/bundles:fetch", call("POST", `/nodes/${id}/bundles:fetch`, {kind, version}));
    expect((await ask("n-1", "xray", 5)).status).toBe(202);
    expect(m.state.nodeBundles.items.find((i) => i.kind === "xray")).toMatchObject({wanted: 5, fetch_state: "fetching"});
    const refused = await ask("n-1", "geoip", 9);
    expect(refused.status).toBe(422);
    expect(code(refused.body)).toBe("kind_refused");
    expect(code((await ask("n-1", "xray", 99)).body)).toBe("bundle_state");
    expect(code((await ask("n-off", "xray", 5)).body)).toBe("node_state");
  });
});

describe("ACME settings", () => {
  const put = (m: ReturnType<typeof mock>, over: Record<string, unknown>) =>
    m.send("PUT /settings/acme", call("PUT", "/settings/acme", {enabled: true, ca: "letsencrypt", auto_panel: false, auto_admin: false, ...over}));
  it("needs EAB keys for ZeroSSL once, and never answers with them", async () => {
    const m = mock();
    expect(code((await put(m, {ca: "zerossl"})).body)).toBe("acme_eab_needed");
    const saved = await put(m, {ca: "zerossl", eab: {kid: "kid-1", hmac: "hmac-secret-value"}});
    expect(saved.status).toBe(200);
    expect(JSON.stringify(saved.body)).not.toContain("hmac-secret-value");
    expect(m.state.acme.accounts.find((a) => a.ca === "zerossl")?.eab_set).toBe(true);
    expect((await put(m, {ca: "zerossl"})).status).toBe(200);
  });
  it("allows automatic panel and admin only with Let's Encrypt and CAA seen in the last day", async () => {
    const m = mock();
    expect(code((await put(m, {ca: "zerossl", eab: {kid: "k", hmac: "h"}, auto_panel: true})).body)).toBe("caa_ca");
    expect(code((await put(m, {auto_admin: true})).body)).toBe("caa_not_seen");
    expect((await put(m, {auto_panel: true})).status).toBe(200);
    m.state.acme.hosts[0]!.caa_seen_at = iso(Date.now(), -2 * DAY);
    expect(code((await put(m, {auto_panel: true})).body)).toBe("caa_not_seen");
  });
  it("accepts the terms only as they are stored, and deactivates only a ready account", async () => {
    const m = mock();
    await put(m, {ca: "zerossl", eab: {kid: "k", hmac: "h"}});
    const terms = m.state.acme.accounts.find((a) => a.ca === "zerossl")!.terms_url!;
    expect(code((await m.send("POST /acme/accounts/{ca}:accept-terms", call("POST", "/acme/accounts/zerossl:accept-terms", {terms_url: "https://other.example/terms"}))).body)).toBe("terms_changed");
    expect((await m.send("POST /acme/accounts/{ca}:accept-terms", call("POST", "/acme/accounts/zerossl:accept-terms", {terms_url: terms}))).status).toBe(200);
    expect((await m.send("POST /acme/accounts/{ca}:deactivate", call("POST", "/acme/accounts/zerossl:deactivate"))).status).toBe(202);
    const fresh = mock();
    expect(code((await fresh.send("POST /acme/accounts/{ca}:deactivate", call("POST", "/acme/accounts/zerossl:deactivate"))).body)).toBe("acme_not_ready");
  });
});

describe("issuing, revoking and retiring", () => {
  const issue = (m: ReturnType<typeof mock>, body: unknown) => m.send("POST /certificates:issue", call("POST", "/certificates:issue", body));
  const zone = "dns.example.ir";
  it("refuses a test of a host, a zone that is not live, and a closed gate, with the document's codes", async () => {
    const m = mock({orders: []});
    expect(code((await issue(m, {kind: "panel", purpose: "test"})).body)).toBe("test_wildcard_only");
    expect(code((await issue(m, {kind: "wildcard", purpose: "issue", zone: "dns.other.ir"})).body)).toBe("zone_not_live");
    expect(code((await issue(mock({zone: ""}), {kind: "wildcard", purpose: "issue", zone})).body)).toBe("domain_not_set");
    m.state.acme.enabled = false;
    expect(code((await issue(m, {kind: "wildcard", purpose: "issue", zone})).body)).toBe("acme_not_ready");
    // A test needs only the staging account, so the closed switch does not stop it.
    expect((await issue(m, {kind: "wildcard", purpose: "test", zone})).status).toBe(202);
  });
  it("queues an order, then answers order_open for the same set", async () => {
    const m = mock({orders: []});
    expect((await issue(m, {kind: "wildcard", purpose: "issue", zone})).status).toBe(202);
    expect(m.state.orders[0]).toMatchObject({kind: "wildcard", purpose: "issue", state: "queued"});
    expect(code((await issue(m, {kind: "wildcard", purpose: "issue", zone})).body)).toBe("order_open");
  });
  it("holds a host for its switch and for the CAA proof", async () => {
    const m = mock({orders: []});
    expect(code((await issue(m, {kind: "admin", purpose: "issue"})).body)).toBe("auto_off");
    m.state.acme.auto_admin = true;
    expect(code((await issue(m, {kind: "admin", purpose: "issue"})).body)).toBe("caa_not_seen");
    expect((await issue(m, {kind: "panel", purpose: "issue"})).status).toBe(202);
  });
  it("revokes an issued row for any reason and an uploaded one for a compromise only, and takes the holder's rows for a compromise", async () => {
    const m = mock({certificates: [certRowFixture(), certRowFixture({source: "uploaded"}), certRowFixture({kind: "panel", names: ["panel.example.ir"]})]});
    const [issued, uploaded, panel] = m.state.certificates;
    const revoke = (id: string, reason: string) => m.send("POST /certificates/{id}:revoke", call("POST", `/certificates/${id}:revoke`, {reason}));
    expect(code((await revoke(uploaded!.id, "superseded")).body)).toBe("revoke_uploaded");
    const taken = await revoke(issued!.id, "key_compromise");
    expect(taken.status).toBe(202);
    expect((taken.body as {ids: string[]}).ids.sort()).toEqual([issued!.id, uploaded!.id].sort());
    expect(panel!.revocation).toBeUndefined();
    expect(code((await revoke(issued!.id, "superseded")).body)).toBe("revoke_open");
    expect(code((await revoke("missing", "superseded")).body)).toBe("not_found");
  });
  it("retires an active row once", async () => {
    const m = mock({certificates: [certRowFixture()]});
    const id = m.state.certificates[0]!.id;
    expect((await m.send("POST /certificates/{id}:retire", call("POST", `/certificates/${id}:retire`))).status).toBe(204);
    expect((await m.send("POST /certificates/{id}:retire", call("POST", `/certificates/${id}:retire`))).status).toBe(404);
  });
});

describe("the web hosts (p6-ops 5.11)", () => {
  const panelRow = (over: Parameters<typeof certRowFixture>[0] = {}) => certRowFixture({kind: "panel", names: ["panel.example.ir", "verify.example.ir"], ...over});

  // Mutation: the panel's switch opens without the claim host's CAA records.
  it("asks for the CAA records of the claim host before the panel's switch", async () => {
    const m = mock();
    m.state.acme.hosts.find((h) => h.kind === "claim")!.caa_seen_at = undefined;
    const reply = await m.send("PUT /settings/acme", call("PUT", "/settings/acme", {enabled: true, ca: "letsencrypt", auto_panel: true, auto_admin: false}));
    expect(code(reply.body)).toBe("caa_not_seen");
  });

  // Mutation: the served row follows the choice without an apply run, or a renewal replaces the chosen row, or retiring leaves the choice.
  it("serves a chosen upload only after an apply run, keeps it beside a later certificate, and ends the choice with a retire", async () => {
    const issued = panelRow({not_after: iso(Date.now(), 80 * DAY)});
    const upload = panelRow({source: "uploaded", not_after: iso(Date.now(), 30 * DAY)});
    const m = mock({certificates: [issued, upload]});
    mockApply(m.state);
    const panel = () => mockWebHosts(m.state).find((h) => h.kind === "panel")!;
    expect(panel()).toMatchObject({served: {why: "issued", certificate_id: issued.id}});

    const serve = await m.send("POST /certificates/{id}:serve", call("POST", `/certificates/${upload.id}:serve`));
    expect(serve.body).toEqual({kind: "panel", certificate_id: upload.id});
    expect(panel()).toMatchObject({served: {why: "issued"}, waiting: {why: "chosen", certificate_id: upload.id}});
    mockApply(m.state);
    expect(panel().served.why).toBe("chosen");
    expect(panel().waiting).toBeUndefined();

    const back = await m.send("POST /certificates:automatic", call("POST", "/certificates:automatic", {kind: "panel"}));
    expect(back.body).toEqual({kind: "panel", certificate_id: issued.id});

    await m.send("POST /certificates/{id}:serve", call("POST", `/certificates/${upload.id}:serve`));
    await m.send("POST /certificates/{id}:retire", call("POST", `/certificates/${upload.id}:retire`));
    expect(m.state.pinned.panel).toBeUndefined();
  });

  it("refuses to choose an issued row, a row of another host and a zone's row", async () => {
    const other = panelRow({source: "uploaded", names: ["panel.other.ir"]});
    const m = mock({certificates: [panelRow(), other, certRowFixture({source: "uploaded"})]});
    for (const row of m.state.certificates) {
      const reply = await m.send("POST /certificates/{id}:serve", call("POST", `/certificates/${row.id}:serve`));
      expect(code(reply.body), row.id).toBe("cert_not_servable");
    }
    expect(m.state.pinned).toEqual({});
  });
});
