import {describe, expect, it} from "vitest";

import {canTakeRows} from "../admin/hooks/catalogTypes.ts";
import {HELD_LICENCE_REVISION_ID, HELD_REVISION_ID, KEPT_FIXTURE} from "./catalogFixtures.ts";
import {createCatalogMock} from "./catalogMock.ts";
import type {MockCall, MockKey} from "./mock.ts";

// The mock of the P6 catalogue routes (p6-catalog 15.1): every refusal the document names that a page shows, and the rules a page leans on. If the mock
// stops refusing, the e2e specs would pass against a server that does not exist.

const call = (method: string, pathname: string, body?: unknown, query = ""): MockCall => ({method, path: pathname, query: new URLSearchParams(query), body, headers: {}, pageUrl: "https://admin.example.ir/fa/catalog"});

function mock(over: Parameters<typeof createCatalogMock>[0] = {}) {
  const m = createCatalogMock(over);
  const send = async (key: MockKey, c: MockCall) => {
    const handler = m.handlers[key];
    expect(handler, `${key} has no handler`).toBeDefined();
    const reply = await handler!(c, undefined as never);
    return {status: reply.status ?? 200, body: reply.body as Record<string, unknown> | undefined};
  };
  return {...m, send};
}
const code = (body: unknown) => (body as {code: string}).code;
const reason = (body: unknown) => (body as {fields: {code: string}[]}).fields[0]!.code;

describe("sources", () => {
  it("refuses to switch the base off, switches another off and back, and finds a source whose id holds a slash", async () => {
    const m = mock();
    const base = await m.send("PATCH /catalog/sources/{id}", call("PATCH", "/catalog/sources/base", {enabled: false}));
    expect([base.status, code(base.body)]).toEqual([409, "source_required"]);
    expect(m.state.sources.find((s) => s.id === "base")?.enabled).toBe(true);

    expect((await m.send("PATCH /catalog/sources/{id}", call("PATCH", "/catalog/sources/hagezi%2Fpro", {enabled: false}))).status).toBe(200);
    expect(m.state.sources.find((s) => s.id === "hagezi/pro")).toMatchObject({enabled: false, state: "off"});
    await m.send("PATCH /catalog/sources/{id}", call("PATCH", "/catalog/sources/hagezi%2Fpro", {enabled: true}));
    expect(m.state.sources.find((s) => s.id === "hagezi/pro")?.state).toBe("ok");
    expect((await m.send("PATCH /catalog/sources/{id}", call("PATCH", "/catalog/sources/nothing", {enabled: true}))).status).toBe(404);
  });
  it("asks for the fresh code only while the window is closed", async () => {
    const m = mock({freshRequired: true});
    const first = await m.send("PATCH /catalog/sources/{id}", call("PATCH", "/catalog/sources/hagezi%2Fpro", {enabled: false}));
    expect([first.status, code(first.body)]).toEqual([403, "totp_fresh_required"]);
    expect(m.state.writes).toEqual([]);
    await m.send("POST /auth/totp/fresh", call("POST", "/auth/totp/fresh"));
    expect((await m.send("PATCH /catalog/sources/{id}", call("PATCH", "/catalog/sources/hagezi%2Fpro", {enabled: false}))).status).toBe(200);
    expect(m.state.writes).toEqual(["PATCH /catalog/sources/{id}"]);
  });
});

describe("revisions", () => {
  it("accepts a held revision, makes the old one previous, clears the hold, and refuses a second decision", async () => {
    const m = mock();
    const first = await m.send("POST /catalog/revisions/{id}:accept", call("POST", `/catalog/revisions/${HELD_REVISION_ID}:accept`, {}));
    expect(first.status).toBe(202);
    const source = m.state.sources.find((s) => s.id === "bootmortis")!;
    expect(source.held_revision_id).toBeNull();
    expect(source.accepted_entries).toBe(38_000);
    expect(m.state.revisions.filter((r) => r.source_id === "bootmortis" && r.state === "previous")).toHaveLength(1);
    const second = await m.send("POST /catalog/revisions/{id}:accept", call("POST", `/catalog/revisions/${HELD_REVISION_ID}:accept`, {}));
    expect([second.status, code(second.body)]).toEqual([409, "revision_state"]);
  });
  it("rejects, then reopens only a rejected one, which removes its row", async () => {
    const m = mock();
    const rejected = m.state.revisions.find((r) => r.state === "rejected")!;
    const bad = await m.send("POST /catalog/revisions/{id}:reopen", call("POST", `/catalog/revisions/${HELD_LICENCE_REVISION_ID}:reopen`, {}));
    expect(code(bad.body)).toBe("revision_state");
    await m.send("POST /catalog/revisions/{id}:reject", call("POST", `/catalog/revisions/${HELD_LICENCE_REVISION_ID}:reject`, {note: "no"}));
    expect(m.state.revisions.find((r) => r.id === HELD_LICENCE_REVISION_ID)?.state).toBe("rejected");
    expect((await m.send("POST /catalog/revisions/{id}:reopen", call("POST", `/catalog/revisions/${rejected.id}:reopen`, {}))).status).toBe(202);
    expect(m.state.revisions.some((r) => r.id === rejected.id)).toBe(false);
    expect(m.state.sources.find((s) => s.id === "bootmortis")?.rejected_count).toBe(0);
  });
  it("reads the detail with the licence text beside the accepted one", async () => {
    const m = mock();
    const detail = (await m.send("GET /catalog/revisions/{id}", call("GET", `/catalog/revisions/${HELD_LICENCE_REVISION_ID}`))).body as {accepted_licence_text?: string; licence_text: string};
    expect(detail.accepted_licence_text).toBeTruthy();
    expect(detail.licence_text).not.toBe(detail.accepted_licence_text);
    expect((await m.send("GET /catalog/revisions/{id}", call("GET", "/catalog/revisions/nothing"))).status).toBe(404);
  });
});

describe("requests, rebuild and restore", () => {
  it("runs a request through queued, running and done, and says request_running for the same one while it waits", async () => {
    const m = mock();
    const first = await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {}));
    expect(first.status).toBe(202);
    const id = (first.body as {request_id: string}).request_id;
    expect(code((await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {}))).body)).toBe("request_running");
    expect(((await m.send("GET /catalog/status", call("GET", "/catalog/status"))).body as {building: boolean}).building).toBe(true);
    const states = [];
    for (let i = 0; i < 2; i++) states.push(((await m.send("GET /catalog/requests/{id}", call("GET", `/catalog/requests/${id}`))).body as {state: string}).state);
    expect(states).toEqual(["running", "done"]);
    expect(((await m.send("GET /catalog/status", call("GET", "/catalog/status"))).body as {building: boolean}).building).toBe(false);
    expect((await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {}))).status).toBe(202);
  });
  it("ends a request failed with the error of the worker", async () => {
    const m = mock({requestError: "build_failed"});
    const id = ((await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {}))).body as {request_id: string}).request_id;
    await m.send("GET /catalog/requests/{id}", call("GET", `/catalog/requests/${id}`));
    expect((await m.send("GET /catalog/requests/{id}", call("GET", `/catalog/requests/${id}`))).body).toMatchObject({state: "failed", error: "build_failed"});
  });
  it("takes the rows of a kept service only with the digest the admin saw, and then lists it no more", async () => {
    const m = mock();
    const kept = KEPT_FIXTURE[0]!;
    const stale = await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {accept_imports: [{slug: kept.slug, rows_sha256: "0".repeat(64)}]}));
    expect([stale.status, code(stale.body)]).toEqual([409, "revision_state"]);
    expect((await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {accept_imports: [{slug: kept.slug, rows_sha256: kept.rows_sha256}]}))).status).toBe(202);
    const version = m.state.status.current!.version;
    expect(m.state.versionDetails[version]!.report.kept_services.map((k) => k.slug)).not.toContain(kept.slug);
    const many = Array.from({length: 101}, (_, i) => ({slug: `s${i}`, rows_sha256: "a".repeat(64)}));
    expect((await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {accept_imports: many}))).status).toBe(400);
  });
  it("does not take the rows of a service that is over its limit: they cannot be taken, and it stays listed (8.2 item 5)", async () => {
    const m = mock();
    const limited = KEPT_FIXTURE.find((k) => k.reason === "limit")!;
    expect(canTakeRows(limited)).toBe(false);
    expect(canTakeRows(KEPT_FIXTURE[0]!)).toBe(true);
    const refused = await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {accept_imports: [{slug: limited.slug, rows_sha256: limited.rows_sha256}]}));
    expect([refused.status, code(refused.body)]).toEqual([409, "revision_state"]);
    expect(m.state.versionDetails[m.state.status.current!.version]!.report.kept_services.map((k) => k.slug)).toContain(limited.slug);
  });
  it("restores the pair, and one source; a person-only source needs the revision it replaces; nothing to go back to is refused", async () => {
    const m = mock();
    expect((await m.send("POST /catalog/versions:restore", call("POST", "/catalog/versions:restore", {}))).status).toBe(202);
    const bootmortis = m.state.status.restore_sources.find((r) => r.source === "bootmortis")!;
    const missing = await m.send("POST /catalog/versions:restore", call("POST", "/catalog/versions:restore", {source: "bootmortis"}));
    expect([missing.status, code(missing.body)]).toEqual([409, "revision_state"]);
    expect((await m.send("POST /catalog/versions:restore", call("POST", "/catalog/versions:restore", {source: "bootmortis", replaces: bootmortis.replaces}))).status).toBe(202);
    expect(code((await m.send("POST /catalog/versions:restore", call("POST", "/catalog/versions:restore", {source: "oisd/big"}))).body)).toBe("nothing_to_restore");
    const bare = mock();
    // Sources a person returns are no part of the pair: with nothing else to put back, the pair restore is refused.
    bare.state.status.pair_sources = [];
    expect(code((await bare.send("POST /catalog/versions:restore", call("POST", "/catalog/versions:restore", {}))).body)).toBe("nothing_to_restore");
  });
});

describe("services", () => {
  const draft = (over: Record<string, unknown> = {}) => ({slug: "new-one", category: "tools", name_en: "New One", name_fa: "جدید", domains: [{pattern: "new-one.example.com", kind: "domain"}], iranian: false, risk: false, ...over});
  it("filters by text, category, state and flag", async () => {
    const m = mock();
    const list = async (query: string) => ((await m.send("GET /catalog/services", call("GET", "/catalog/services", undefined, query))).body as {items: {slug: string}[]}).items.map((s) => s.slug);
    expect(await list("q=music")).toEqual(["example-music"]);
    expect(await list("category=finance")).toEqual(["example-bank"]);
    expect(await list("state=deprecated")).toEqual(["example-old"]);
    expect(await list("flag=registered_again")).toEqual(["example-video"]);
  });
  it("creates a service with its override, and refuses a taken slug, an unknown logo and an Iranian name", async () => {
    const m = mock();
    expect((await m.send("POST /catalog/services", call("POST", "/catalog/services", draft()))).status).toBe(201);
    expect(m.state.overrides[0]).toMatchObject({target: "service", key: "new-one", op: "add"});
    expect(code((await m.send("POST /catalog/services", call("POST", "/catalog/services", draft()))).body)).toBe("slug_taken");
    expect(code((await m.send("POST /catalog/services", call("POST", "/catalog/services", draft({slug: "two", logo: "none", domains: []})))).body)).toBe("logo_unknown");
    const iranian = await m.send("POST /catalog/services", call("POST", "/catalog/services", draft({slug: "three", domains: [{pattern: "three.example.ir", kind: "domain"}]})));
    expect([iranian.status, code(iranian.body)]).toEqual([422, "iranian_name"]);
    expect((await m.send("POST /catalog/services", call("POST", "/catalog/services", draft({slug: "three", iranian: true, domains: [{pattern: "three.example.ir", kind: "domain"}]})))).status).toBe(201);
  });
  it("names the reason of a refused domain", async () => {
    const m = mock();
    const add = (pattern: string) => m.send("POST /catalog/services/{slug}/domains", call("POST", "/catalog/services/example-music/domains", {add: [{pattern, kind: "domain"}]}));
    for (const [pattern, why] of [["com", "public_suffix"], ["cdn.example.net", "denylist"], ["chat.example.com", "other_service"]] as const) {
      const r = await add(pattern);
      expect([r.status, code(r.body), reason(r.body)], pattern).toEqual([422, "domain_refused", why]);
    }
    expect((await add("fresh.example.com")).status).toBe(200);
    for (let i = 0; i < 13; i++) await add(`fill${i}.example.com`);
    expect(reason((await add("one-more.example.com")).body)).toBe("limit");
  });
  it("keeps the one-domain flag in step with the domains", async () => {
    const m = mock();
    const edit = (body: unknown) => m.send("POST /catalog/services/{slug}/domains", call("POST", "/catalog/services/example-chat/domains", body));
    await edit({add: [{pattern: "chat2.example.com", kind: "domain"}]});
    expect(m.state.services.find((s) => s.slug === "example-chat")?.flags).not.toContain("one_domain");
    await edit({remove: ["chat2.example.com"]});
    expect(m.state.services.find((s) => s.slug === "example-chat")?.flags).toContain("one_domain");
  });
  it("patches names, state and logo, and a Persian name read clears the flag", async () => {
    const m = mock();
    const patch = (body: unknown) => m.send("PATCH /catalog/services/{slug}", call("PATCH", "/catalog/services/example-chat", body));
    expect(code((await patch({logo: "nothing"})).body)).toBe("logo_unknown");
    expect((await patch({name_fa: "پیام‌رسان", state: "deprecated"})).status).toBe(200);
    expect(m.state.services.find((s) => s.slug === "example-chat")).toMatchObject({state: "deprecated", name_fa_reviewed: true});
    expect(m.state.services.find((s) => s.slug === "example-chat")?.flags).not.toContain("name_unreviewed");
  });
});

describe("lists and overrides", () => {
  const add = (m: ReturnType<typeof mock>, list: string, pattern: string, note = "a reason") => m.send("POST /catalog/lists/{list}", call("POST", `/catalog/lists/${list}`, {add: [{pattern, note}]}));
  it("refuses a pattern with one label, and for no-redirect one under .ir, one that covers a service, and a missing note", async () => {
    const m = mock();
    expect(code((await add(m, "protected", "com")).body)).toBe("pattern_invalid");
    expect(code((await add(m, "no-redirect", "fresh.example.ir")).body)).toBe("tld_rule");
    expect(code((await add(m, "no-redirect", "example.com")).body)).toBe("covers_service");
    expect((await add(m, "protected", "fresh.example.ir")).status).toBe(200);
    expect(code((await add(m, "protected", "other.example.ir", " ")).body)).toBe("validation_failed");
    expect(m.state.lists.protected.map((r) => r.pattern)).toContain("fresh.example.ir");
  });
  it("refuses to remove a name an Iranian service gives, and removes another with a note and an override", async () => {
    const m = mock();
    m.state.lists["no-redirect"].push({pattern: "bank.example.ir", scope: "domain", origin: "base", flags: []});
    const refused = await m.send("POST /catalog/lists/{list}", call("POST", "/catalog/lists/no-redirect", {remove: [{pattern: "bank.example.ir", note: "x"}]}));
    expect(code(refused.body)).toBe("iranian_name");
    const removed = await m.send("POST /catalog/lists/{list}", call("POST", "/catalog/lists/no-redirect", {remove: [{pattern: "example.com", note: "x"}]}));
    expect(removed.status).toBe(200);
    expect(m.state.lists["no-redirect"].map((r) => r.pattern)).not.toContain("example.com");
    expect(m.state.overrides[0]).toMatchObject({target: "no_redirect", key: "example.com", op: "remove"});
  });
  it("searches a list and keeps an unknown list a 404", async () => {
    const m = mock();
    const rows = ((await m.send("GET /catalog/lists/{list}", call("GET", "/catalog/lists/no-redirect", undefined, "origin=admin"))).body as {items: {pattern: string}[]}).items;
    expect(rows.map((r) => r.pattern)).toEqual(["shop.example.net"]);
    expect((await m.send("GET /catalog/lists/{list}", call("GET", "/catalog/lists/other"))).status).toBe(404);
  });
  it("undoes an override, but never the add of a service", async () => {
    const m = mock();
    const service = m.state.overrides.find((o) => o.target === "service")!;
    const permanent = await m.send("DELETE /catalog/overrides/{id}", call("DELETE", `/catalog/overrides/${service.id}`));
    expect([permanent.status, code(permanent.body)]).toEqual([409, "service_permanent"]);
    const other = m.state.overrides.find((o) => o.target === "no_redirect")!;
    expect((await m.send("DELETE /catalog/overrides/{id}", call("DELETE", `/catalog/overrides/${other.id}`))).status).toBe(204);
    expect(m.state.overrides.some((o) => o.id === other.id)).toBe(false);
    expect((await m.send("DELETE /catalog/overrides/{id}", call("DELETE", `/catalog/overrides/${other.id}`))).status).toBe(404);
  });
});

describe("geoip", () => {
  it("looks an address up, and refuses one that is not an address", async () => {
    const m = mock();
    const hit = await m.send("GET /catalog/geoip/lookup", call("GET", "/catalog/geoip/lookup", undefined, "addr=203.0.113.9"));
    expect(hit.body).toMatchObject({country: "IR", city: "Tehran"});
    const bad = await m.send("GET /catalog/geoip/lookup", call("GET", "/catalog/geoip/lookup", undefined, "addr=not-an-address"));
    expect([bad.status, code(bad.body)]).toEqual([400, "validation_failed"]);
    expect((await m.send("GET /catalog/geoip/lookup", call("GET", "/catalog/geoip/lookup", undefined, "addr=999.1.1.1"))).status).toBe(400);
  });
});

// The OpenAPI document marks these fields `x-omitempty: false`: the route writes `null` when there is no value and does not leave the field out. A mock
// that left them out would pass pages that test `=== undefined` against a server that never says it (round 1 of A2: every source read as held).
describe("the shape of the answers", () => {
  const get = async (key: MockKey, path: string, query?: string) => {
    const reply = await mock().send(key, call("GET", path, undefined, query));
    expect(reply.status, `${key} ${path}`).toBe(200);
    return reply.body as Record<string, unknown>;
  };
  const hasNull = (row: Record<string, unknown>, field: string) => expect(row[field], field).toBeNull();
  it("sends null for a source with nothing held, no error and no count", async () => {
    const rows = ((await get("GET /catalog/sources", "/catalog/sources")).items as Record<string, unknown>[]).filter((r) => r.state !== "held");
    expect(rows.length).toBeGreaterThan(1);
    for (const row of rows) hasNull(row, "held_revision_id");
    for (const row of rows.filter((r) => r.state === "ok")) hasNull(row, "last_error");
  });
  it("sends null for a node without a version, a restore source whose count is not known, and a status with nothing failed", async () => {
    const status = await get("GET /catalog/status", "/catalog/status");
    hasNull(status, "failed");
    hasNull(status, "restore_owed");
    expect((status.nodes as Record<string, unknown>[]).some((n) => n.catalog_version === null)).toBe(true);
    expect((status.restore_sources as Record<string, unknown>[]).some((r) => r.leaves === null)).toBe(true);
  });
  it("sends null for the count of a revision that takes no never-proxied name with it, and for a revision not yet decided", async () => {
    const detail = await get("GET /catalog/revisions/{id}", `/catalog/revisions/${HELD_LICENCE_REVISION_ID}`);
    hasNull(detail, "never_proxied_leaving");
    hasNull(detail, "never_proxied_lacking");
    hasNull(detail, "decided_at");
  });
  // p6-catalog 6.8 item 6: an `uncompared` hold has no sample and no count of names added or removed, and the answer says null, never 0. This fails if the
  // fixture (and so the contract the page is built against) goes back to a number there, or loses the number of never-proxied rows it lacks.
  it("sends null for the names added and removed of an uncompared hold, and the never-proxied rows it lacks", async () => {
    const detail = await get("GET /catalog/revisions/{id}", `/catalog/revisions/${HELD_REVISION_ID}`);
    hasNull(detail, "added_count");
    hasNull(detail, "removed_count");
    expect(detail.never_proxied_lacking).toBe(1_800);
  });
  it("sends null for a service without a logo or regions, and for a domain not yet checked as dead", async () => {
    const detail = await get("GET /catalog/services/{slug}", "/catalog/services/example-chat");
    hasNull(detail, "logo");
    hasNull(detail, "allowed_regions");
    const row = ((await get("GET /catalog/services", "/catalog/services")).items as Record<string, unknown>[]).find((s) => s.logo === null);
    expect(row).toBeDefined();
    const domain = (detail.domains as Record<string, unknown>[])[0]!;
    hasNull(domain, "dead_since");
    hasNull(domain, "reregistered_at");
  });
  it("sends null for a lookup that found a country alone", async () => {
    const found = await get("GET /catalog/geoip/lookup", "/catalog/geoip/lookup", "addr=8.8.8.8");
    for (const field of ["city", "asn", "network"]) hasNull(found, field);
  });
  it("sends a service the page just made with null logo and regions, and a failed request with its error", async () => {
    const m = mock();
    m.state.requestError = "build_failed";
    const made = await m.send("POST /catalog/services", call("POST", "/catalog/services", {slug: "new-one", category: "tools", name_en: "New One", name_fa: "جدید", domains: [{pattern: "new-one.example.com", kind: "domain"}], iranian: false, risk: false}));
    expect(made.status).toBe(201);
    hasNull(made.body as Record<string, unknown>, "logo");
    hasNull(made.body as Record<string, unknown>, "allowed_regions");
    const accepted = await m.send("POST /catalog/versions:rebuild", call("POST", "/catalog/versions:rebuild", {}));
    const id = (accepted.body as {request_id: string}).request_id;
    const rows: Record<string, unknown>[] = [];
    for (let i = 0; i < 2; i++) rows.push((await m.send("GET /catalog/requests/{id}", call("GET", `/catalog/requests/${id}`))).body as Record<string, unknown>);
    hasNull(rows[0]!, "error");
    expect(rows[1]!.error).toBe("build_failed");
  });
  it("clears the regions of a service with an empty list, as the route does, and the answer then carries null", async () => {
    const m = mock();
    m.state.services.find((s) => s.slug === "example-music")!.allowed_regions = ["IR"];
    const patched = await m.send("PATCH /catalog/services/{slug}", call("PATCH", "/catalog/services/example-music", {allowed_regions: []}));
    expect(patched.status).toBe(200);
    expect((patched.body as {allowed_regions: unknown}).allowed_regions).toBeNull();
  });
});
