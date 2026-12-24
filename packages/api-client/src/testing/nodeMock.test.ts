/// <reference types="node" />
import {readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {enrollmentFixture, freeCounterFixture, hexFingerprint, nodeFixture, pairFixture} from "./adminFixtures.ts";
import {createCatalogMock} from "./catalogMock.ts";
import type {MockCall} from "./mock.ts";
import {createNodeMock} from "./nodeMock.ts";
import {createOpsMock} from "./opsMock.ts";

// The mock of the P4 admin routes (p4-nodes 9.2) has to answer every operation of the document, and the rules a screen shows (T-339, T-546,
// T-556). The first test reads the operations from api/admin-openapi.yaml, so an operation added to the document without a handler fails here.

const repo = path.resolve(import.meta.dirname, "../../../..");

function operationsOfTag(tag: string): string[] {
  const out: string[] = [];
  let route = "";
  let method = "";
  for (const line of readFileSync(path.join(repo, "api/admin-openapi.yaml"), "utf8").split("\n")) {
    const p = /^ {2}(\/\S*):$/.exec(line);
    if (p) route = p[1]!;
    const m = /^ {4}(get|put|post|patch|delete):$/.exec(line);
    if (m) method = m[1]!.toUpperCase();
    if (line.trim() === `tags: [${tag}]` && route && method) out.push(`${method} ${route}`);
  }
  return out;
}

const call = (method: string, pathname: string, body?: unknown, query = ""): MockCall => ({
  method,
  path: pathname,
  query: new URLSearchParams(query),
  body,
  headers: {},
  pageUrl: "https://admin.example.ir/fa/nodes",
});

describe("the P4 admin mock", () => {
  // The P6 operations routes (p6-ops 10.1) and the catalogue routes (p6-catalog 15.1) carry the same tag as the P4 ones, and their mocks are opsMock.ts and
  // catalogMock.ts: the three mocks together have to cover the tag.
  it("has a handler for every operation tagged nodes in api/admin-openapi.yaml, in this mock, the operations mock or the catalogue mock", () => {
    const handlers = {...createNodeMock().handlers, ...createOpsMock().handlers, ...createCatalogMock().handlers};
    const operations = operationsOfTag("nodes");
    expect(operations.length).toBeGreaterThanOrEqual(29);
    expect(operations.filter((o) => !(o in handlers))).toEqual([]);
  });
  it("answers the overview with the node-wide figures only, summed over the nodes that reported one", () => {
    const a = nodeFixture({slot: 1, qps: 100});
    const b = nodeFixture({slot: 2, qps: 250});
    const c = nodeFixture({slot: 3});
    const {handlers} = createNodeMock({nodes: [a, b, c]});
    const body = handlers["GET /overview"]!(call("GET", "/overview"), undefined as never) as {body: {qps?: number; nodes: unknown[]}};
    expect(body.body.qps).toBe(350);
    expect(body.body.nodes).toHaveLength(3);
    const none = createNodeMock({nodes: [c]}).handlers["GET /overview"]!(call("GET", "/overview"), undefined as never) as {body: Record<string, unknown>};
    expect("qps" in none.body).toBe(false);
  });

  it("keeps the counters to the window and the node, with no name and no address in a row (T-339)", () => {
    const a = nodeFixture({slot: 1});
    const b = nodeFixture({slot: 2});
    const {handlers} = createNodeMock({
      nodes: [a, b],
      counters: [
        freeCounterFixture(a, {bucket_start: "2026-11-24T09:00:00Z"}),
        freeCounterFixture(a, {bucket_start: "2026-11-01T09:00:00Z"}),
        freeCounterFixture(b, {bucket_start: "2026-11-24T09:00:00Z"}),
      ],
    });
    const reply = handlers["GET /free-dns/counters"]!(call("GET", "/free-dns/counters", undefined, `from=2026-11-24T00:00:00Z&to=2026-11-25T00:00:00Z&node_id=${a.id}`), undefined as never) as {body: {items: Record<string, unknown>[]}};
    expect(reply.body.items).toHaveLength(1);
    expect(Object.keys(reply.body.items[0]!).sort()).toEqual(["bucket_start", "count", "node_id", "outcome", "rcode", "transport"]);
    const refused = handlers["GET /free-dns/counters"]!(call("GET", "/free-dns/counters", undefined, "from=2026-11-25T00:00:00Z&to=2026-11-24T00:00:00Z"), undefined as never) as {status: number};
    expect(refused.status).toBe(422);
  });

  it("refuses a qps outside 1 to 2000 with qps_out_of_range and changes nothing (T-556)", () => {
    const {handlers, state} = createNodeMock();
    const put = (qps: number, enabled = true) => handlers["PUT /settings/free-dns"]!(call("PUT", "/settings/free-dns", {enabled, qps}), undefined as never) as {status?: number; body: {code?: string}};
    expect(put(0).body.code).toBe("qps_out_of_range");
    expect(put(2001).body.code).toBe("qps_out_of_range");
    expect(state.freeDns.qps).toBe(1000);
    expect(state.writes).toEqual([]);
    const version = state.freeDns.version;
    put(1000);
    expect(state.freeDns.version).toBe(version);
    put(500, false);
    expect(state.freeDns).toMatchObject({enabled: false, qps: 500, version: version + 1});
  });

  it("answers totp_fresh_required until the window is opened, when the spec asks for it", () => {
    const {handlers, state} = createNodeMock({freshRequired: true});
    const put = () => handlers["PUT /settings/free-dns"]!(call("PUT", "/settings/free-dns", {enabled: true, qps: 10}), undefined as never) as {status?: number; body: {code?: string}};
    expect(put()).toMatchObject({status: 403, body: {code: "totp_fresh_required"}});
    handlers["POST /auth/totp/fresh"]!(call("POST", "/auth/totp/fresh", {code: "123456"}), undefined as never);
    expect(put().body).toMatchObject({qps: 10});
    expect(state.writes).toEqual(["PUT /settings/free-dns"]);
  });

  it("gives the old address up with a safe date 30 days on, on an address edit and on a removal (T-546)", () => {
    const a = nodeFixture({slot: 1});
    const b = nodeFixture({slot: 2});
    const {handlers, state} = createNodeMock({nodes: [a, b]});
    handlers["PUT /nodes/{id}/addresses"]!(call("PUT", `/nodes/${a.id}/addresses`, {dns_advertised_ip: "203.0.113.99", proxy_advertised_ip: a.proxy_advertised_ip, free_bind_ip: a.free_bind_ip, free_advertised_ip: a.free_advertised_ip}), undefined as never);
    // Only the DNS address moved: the proxy and the free address were sent back as they were.
    expect(state.givenUp).toHaveLength(1);
    expect(state.givenUp[0]).toMatchObject({address: "203.0.113.11", kind: "dns", node_name: "node-1"});
    const days = (Date.parse(state.givenUp[0]!.safe_from) - Date.parse(state.givenUp[0]!.given_up_at)) / 86_400_000;
    expect(Math.round(days)).toBe(30);
    handlers["DELETE /nodes/{id}"]!(call("DELETE", `/nodes/${b.id}`), undefined as never);
    expect(state.givenUp.map((g) => g.kind).sort()).toEqual(["dns", "dns", "free", "proxy"]);
  });

  it("names the hold as an unmet condition of a withdrawn node, as the hub writes it, and drops it on a release (T-542)", () => {
    const a = nodeFixture({slot: 1, dns_withdrawn: true});
    const {handlers, state} = createNodeMock({nodes: [a]});
    const send = (kind: string) => handlers["POST /nodes/{id}/dns-requests"]!(call("POST", `/nodes/${a.id}/dns-requests`, {kind}), undefined as never);
    send("hold");
    expect(state.nodes[0]).toMatchObject({dns_hold: true, f3_unmet: ["held", "stable_period"]});
    send("release");
    expect(state.nodes[0]).toMatchObject({dns_hold: false, f3_unmet: ["stable_period"]});
  });

  it("writes no condition for a held node that is still in the answer, as the hub does (GW-r1-2)", () => {
    const a = nodeFixture({slot: 1});
    const {handlers, state} = createNodeMock({nodes: [a]});
    const send = (kind: string) => handlers["POST /nodes/{id}/dns-requests"]!(call("POST", `/nodes/${a.id}/dns-requests`, {kind}), undefined as never);
    send("hold");
    expect(state.nodes[0]).toMatchObject({dns_hold: true, f3_unmet: []});
  });

  it("refuses to remove a node that a pair holds, and a pair of two nodes already paired", () => {
    const a = nodeFixture({slot: 1});
    const b = nodeFixture({slot: 2});
    const c = nodeFixture({slot: 3});
    const {handlers} = createNodeMock({nodes: [a, b, c], pairs: [pairFixture(a, b)]});
    const del = handlers["DELETE /nodes/{id}"]!(call("DELETE", `/nodes/${a.id}`), undefined as never) as {status: number; body: {code: string}};
    expect(del).toMatchObject({status: 409, body: {code: "node_paired"}});
    const make = handlers["POST /pairs"]!(call("POST", "/pairs", {primary_node_id: c.id, fallback_node_id: a.id}), undefined as never) as {body: {code: string}};
    expect(make.body.code).toBe("second_peer");
  });

  it("answers the enrolment with the install command once, and a wrong fingerprint with fingerprint_mismatch", () => {
    const {handlers, state} = createNodeMock();
    const made = handlers["POST /node-enrollments"]!(call("POST", "/node-enrollments", {dns_bind_ip: "203.0.113.20", dns_advertised_ip: "203.0.113.20", proxy_bind_ip: "198.51.100.20", proxy_advertised_ip: "198.51.100.20", bound_ip: "192.0.2.50"}), undefined as never) as {status: number; body: {install_command: string}};
    expect(made.status).toBe(201);
    expect(made.body.install_command).toContain("sudo sh");
    // The list holds no command: it is shown once.
    const list = handlers["GET /node-enrollments"]!(call("GET", "/node-enrollments"), undefined as never) as {body: {items: Record<string, unknown>[]}};
    expect(JSON.stringify(list.body)).not.toContain("install_command");
    state.enrollments[0]!.state = "pending_approval";
    state.enrollments[0]!.key_fingerprint = hexFingerprint(1);
    const bad = handlers["POST /node-enrollments/{id}:confirm"]!(call("POST", `/node-enrollments/${state.enrollments[0]!.id}:confirm`, {fingerprint: hexFingerprint(2), name: "n1"}), undefined as never) as {body: {code: string}};
    expect(bad.body.code).toBe("fingerprint_mismatch");
    // A text that is no hex is refused by the contract's pattern before any comparison (PG-r1-11), and the grouped upper-case form of the right one passes it.
    const label = handlers["POST /node-enrollments/{id}:confirm"]!(call("POST", `/node-enrollments/${state.enrollments[0]!.id}:confirm`, {fingerprint: "SHA256:right", name: "n1"}), undefined as never) as {body: {code: string}};
    expect(label.body.code).toBe("validation_failed");
    const grouped = hexFingerprint(1).toUpperCase().replace(/(.{8})/g, "$1:").slice(0, -1);
    const ok = handlers["POST /node-enrollments/{id}:confirm"]!(call("POST", `/node-enrollments/${state.enrollments[0]!.id}:confirm`, {fingerprint: grouped, name: "n1"}), undefined as never) as {status: number};
    expect(ok.status).toBe(201);
  });
});

describe("the one address of an enrolment in the admin mock (p4-nodes 4.2a)", () => {
  type Reply = {status?: number; body?: {code?: string}};
  const addresses = {dns_bind_ip: "203.0.113.20", dns_advertised_ip: "203.0.113.20", proxy_bind_ip: "198.51.100.20", proxy_advertised_ip: "198.51.100.20"};

  // Catches the mock losing the requirement: a page that stopped sending bound_ip would then pass every case against it.
  it("makes no enrolment without the address", () => {
    const {handlers, state} = createNodeMock();
    const made = handlers["POST /node-enrollments"]!(call("POST", "/node-enrollments", addresses), undefined as never) as Reply;
    expect(made).toMatchObject({status: 422, body: {code: "validation_failed"}});
    expect(state.enrollments).toEqual([]);
  });

  // Catches a change that keeps the refused source once it is the bound one, or one that changes a record no longer waiting for its host.
  it("changes the address of an issued record only, and drops the refused source that became the bound one", () => {
    const {handlers, state} = createNodeMock({enrollments: [enrollmentFixture({state: "issued", bound_ip: "192.0.2.50", refused_from: "192.0.2.9", refused_at: "2026-11-24T10:00:00Z"})]});
    const id = state.enrollments[0]!.id;
    const change = () => handlers["POST /node-enrollments/{id}:source"]!(call("POST", `/node-enrollments/${id}:source`, {bound_ip: "192.0.2.9"}), undefined as never) as Reply;
    expect(change().status).toBe(204);
    expect(state.enrollments[0]).toMatchObject({bound_ip: "192.0.2.9"});
    expect(state.enrollments[0]).not.toHaveProperty("refused_from");
    state.enrollments[0]!.state = "pending_approval";
    expect(change()).toMatchObject({status: 409, body: {code: "enrollment_state"}});
  });
});

describe("the P4b part of the admin mock (p4b-proxy 13.1)", () => {
  const body = (tag: string, over: Record<string, unknown> = {}) => ({
    configs: [{location: {country_code: "DE", city: "Frankfurt"}, tag, priority: 0, enabled: true, note: "", fragment: '{"outbounds":[{"protocol":"vless"}]}', ...over}],
  });
  const reply = (r: unknown) => r as {status?: number; body: {items?: {id: string; tag: string; node_id: string}[]; code?: string}};

  it("keeps tags per node, refuses what the route refuses, and never lists a fragment", () => {
    const a = nodeFixture({slot: 1});
    const b = nodeFixture({slot: 2});
    const {handlers, state} = createNodeMock({nodes: [a, b]});
    const run = (key: string, c: MockCall) => reply(handlers[key as keyof typeof handlers]!(c, undefined as never));
    const made = run("POST /nodes/{id}/xray-configs", call("POST", `/nodes/${a.id}/xray-configs`, body("de-one")));
    expect(made.status).toBe(201);
    expect(run("POST /nodes/{id}/xray-configs", call("POST", `/nodes/${a.id}/xray-configs`, body("de-one"))).body.code).toBe("tag_taken");
    expect(run("POST /nodes/{id}/xray-configs", call("POST", `/nodes/${a.id}/xray-configs`, body("x", {fragment: '{"outbounds":[{"protocol":"freedom"}]}'}))).body.code).toBe("xray_rejected");
    expect(run("POST /nodes/{id}/xray-configs", call("POST", `/nodes/${a.id}/xray-configs`, body("y", {location: {}}))).body.code).toBe("location_invalid");
    const list = run("GET /nodes/{id}/xray-configs", call("GET", `/nodes/${a.id}/xray-configs`));
    expect(JSON.stringify(list.body)).not.toContain('"fragment"');
    // A copy takes the tag with a number on the node that has it, and the reveal is the one answer with a fragment.
    const id = made.body.items![0]!.id;
    run("POST /nodes/{id}/xray-configs", call("POST", `/nodes/${b.id}/xray-configs`, body("de-one")));
    const copied = run("POST /nodes/{id}/xray-configs:copy", call("POST", `/nodes/${a.id}/xray-configs:copy`, {to_node_id: b.id, ids: [id]}));
    expect(copied.body.items![0]!.tag).toBe("de-one-2");
    expect(JSON.stringify(run("POST /xray-configs/{id}:reveal", call("POST", `/xray-configs/${id}:reveal`)).body)).toContain('"fragment"');
    expect(state.xrayConfigs).toHaveLength(3);
    expect(run("DELETE /xray-configs/{id}", call("DELETE", `/xray-configs/${id}`)).status).toBe(204);
    expect(state.xrayConfigs).toHaveLength(2);
  });
});
