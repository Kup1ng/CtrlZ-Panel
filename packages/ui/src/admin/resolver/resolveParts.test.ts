import type {NodeResolver} from "@ctrlz/api-client/admin/hooks/resolver.ts";
import {describe, expect, it} from "vitest";

import {canon, checkDraft, draftOf, isAddressHost, isDirty, moveItem, newGroup, newRule, newUpstream, removeGroup, renameGroup, requestOf, requestOfDoc, type Draft} from "./resolveParts.ts";

// p4b-proxy 8.1 and 8.2: the draft of the resolver document and the rules around it.

const ID1 = "00000000-0000-4000-8000-000000000001";
const ID2 = "00000000-0000-4000-8000-000000000002";

const doc = (over: Partial<NodeResolver> = {}): NodeResolver => ({
  mode: "hybrid",
  groups: [
    {
      name: "main",
      upstreams: [
        {id: ID1, kind: "doh", address: "dns.example.net/dns-query", bootstrap_ip: "203.0.113.7", timeout_ms: 2000, health_interval_s: 30, trusted: true, health: {healthy: true, latency_ms: 12}},
        {id: ID2, kind: "udp", address: "198.51.100.9:53", timeout_ms: 1500, health_interval_s: 30, trusted: false},
      ],
    },
  ],
  rules: [
    {match_type: "suffix", match_value: "example.org", group: "main"},
    {group: "main", final_default: true},
  ],
  available_locations: [],
  ...over,
});

describe("the request a draft makes", () => {
  it("round-trips a document, keeping the ids so the node's health history stays with each row", () => {
    const request = requestOf(draftOf(doc()));
    expect(request.groups[0]!.upstreams.map((u) => u.id)).toEqual([ID1, ID2]);
    expect(request.rules).toEqual([{match_type: "suffix", match_value: "example.org", group: "main"}, {group: "main", final_default: true}]);
    expect(request.mode).toBe("hybrid");
  });

  it("leaves a field empty out so the route's default applies, and trims what it sends", () => {
    const d = draftOf(doc());
    const row = newUpstream("dot");
    row.address = "  dot.example.net ";
    row.bootstrap_ip = " 2001:db8::53 ";
    d.groups[0]!.upstreams.push(row);
    const sent = requestOf(d).groups[0]!.upstreams[2]!;
    expect(sent).toEqual({kind: "dot", address: "dot.example.net", bootstrap_ip: "2001:db8::53", trusted: false});
    expect(sent).not.toHaveProperty("id");
    expect(sent).not.toHaveProperty("timeout_ms");
  });

  it("sends a location only for DoH, and no second address or certificate name for plain UDP", () => {
    const d = draftOf(doc());
    const udp = d.groups[0]!.upstreams[1]!;
    udp.via_location_id = "loc";
    udp.bootstrap_ip = "198.51.100.9";
    udp.tls_name = "x";
    const sent = requestOf(d).groups[0]!.upstreams[1]!;
    expect(sent).not.toHaveProperty("via_location_id");
    expect(sent).not.toHaveProperty("bootstrap_ip");
    expect(sent).not.toHaveProperty("tls_name");
    d.groups[0]!.upstreams[0]!.via_location_id = "loc";
    expect(requestOf(d).groups[0]!.upstreams[0]).toMatchObject({via_location_id: "loc"});
  });
});

describe("what counts as a change", () => {
  it("is nothing for the document as it was read, whatever health it carries", () => {
    expect(isDirty(draftOf(doc()), doc())).toBe(false);
    const other = doc();
    other.groups[0]!.upstreams[0]!.health = {healthy: false, latency_ms: 0};
    expect(canon(requestOfDoc(other))).toBe(canon(requestOfDoc(doc())));
  });
  it("is an edit, a move of a row and a changed mode", () => {
    const d = draftOf(doc());
    d.groups[0]!.upstreams[0]!.address = "dns2.example.net";
    expect(isDirty(d, doc())).toBe(true);
    const moved = draftOf(doc());
    moved.groups[0]!.upstreams = moveItem(moved.groups[0]!.upstreams, 0, 1);
    expect(isDirty(moved, doc())).toBe(true);
    expect(isDirty({...draftOf(doc()), mode: "upstream"}, doc())).toBe(true);
  });
  it("gives one string to one document whatever order its keys were made in", () => {
    expect(canon({mode: "recursive", groups: [], rules: []})).toBe(canon({rules: [], groups: [], mode: "recursive"}));
  });
});

describe("moveItem", () => {
  it("moves one item and leaves the others in order", () => {
    expect(moveItem(["a", "b", "c", "d"], 0, 2)).toEqual(["b", "c", "a", "d"]);
    expect(moveItem(["a", "b", "c", "d"], 3, 1)).toEqual(["a", "d", "b", "c"]);
  });
  it("changes nothing for a move to the same place or outside the list, and never changes its input", () => {
    const list = ["a", "b"];
    expect(moveItem(list, 0, 0)).toEqual(["a", "b"]);
    expect(moveItem(list, 0, 2)).toEqual(["a", "b"]);
    expect(moveItem(list, -1, 0)).toEqual(["a", "b"]);
    moveItem(list, 0, 1);
    expect(list).toEqual(["a", "b"]);
  });
});

describe("checkDraft", () => {
  const good = (): Draft => draftOf(doc());
  it("accepts a good document", () => expect(checkDraft(good())).toBeNull());
  it("asks for an upstream in a mode that uses them, and not in recursive mode", () => {
    const empty: Draft = {mode: "upstream", groups: [], rules: []};
    expect(checkDraft(empty)).toEqual({field: "groups", code: "needs_upstream"});
    expect(checkDraft({...empty, mode: "recursive"})).toBeNull();
  });
  it("names the field of the first problem by the route's path", () => {
    const noName = good();
    noName.groups[0]!.name = "";
    expect(checkDraft(noName)).toEqual({field: "groups/0/name", code: "required"});
    const badName = good();
    badName.groups[0]!.name = "Main Group";
    expect(checkDraft(badName)).toEqual({field: "groups/0/name", code: "invalid"});
    const twice = good();
    twice.groups.push({...newGroup("main")});
    expect(checkDraft(twice)).toEqual({field: "groups/1/name", code: "duplicate"});
    const noAddress = good();
    noAddress.groups[0]!.upstreams[1]!.address = " ";
    expect(checkDraft(noAddress)).toEqual({field: "groups/0/upstreams/1/address", code: "required"});
    const slow = good();
    slow.groups[0]!.upstreams[0]!.timeout_ms = "70000";
    expect(checkDraft(slow)).toEqual({field: "groups/0/upstreams/0/timeout_ms", code: "out_of_range"});
    const words = good();
    words.groups[0]!.upstreams[0]!.health_interval_s = "soon";
    expect(checkDraft(words)).toEqual({field: "groups/0/upstreams/0/health_interval_s", code: "invalid"});
  });
  it("wants an address to dial for an encrypted upstream named by host, and not for one named by address", () => {
    const d = good();
    d.groups[0]!.upstreams[0]!.bootstrap_ip = "";
    expect(checkDraft(d)).toEqual({field: "groups/0/upstreams/0/bootstrap_ip", code: "required"});
    d.groups[0]!.upstreams[0]!.address = "203.0.113.7/dns-query";
    expect(checkDraft(d)).toBeNull();
  });
  it("wants every rule to name a value and a group that exists, and the final default last", () => {
    const noValue = good();
    noValue.rules[0]!.match_value = " ";
    expect(checkDraft(noValue)).toEqual({field: "rules/0/match_value", code: "required"});
    const lost = good();
    lost.rules[0]!.group = "gone";
    expect(checkDraft(lost)).toEqual({field: "rules/0/group", code: "unknown"});
    const early = good();
    early.rules.push(newRule("main"));
    early.rules[2]!.match_value = "a.example";
    expect(checkDraft(early)).toEqual({field: "rules/1/final_default", code: "not_last"});
  });
});

describe("isAddressHost", () => {
  it("tells an address from a name, with a port or a path", () => {
    expect(isAddressHost("203.0.113.7")).toBe(true);
    expect(isAddressHost("203.0.113.7:853")).toBe(true);
    expect(isAddressHost("203.0.113.7/dns-query")).toBe(true);
    expect(isAddressHost("[2001:db8::1]:443/q")).toBe(true);
    expect(isAddressHost("2001:db8::1")).toBe(true);
    expect(isAddressHost("dns.example.net:853")).toBe(false);
    expect(isAddressHost("dns.example.net/dns-query")).toBe(false);
  });
});

describe("groups and the rules that name them", () => {
  it("moves a rule with the rename of its group", () => {
    const d = renameGroup(draftOf(doc()), 0, "primary");
    expect(d.groups[0]!.name).toBe("primary");
    expect(d.rules.map((r) => r.group)).toEqual(["primary", "primary"]);
  });
  it("keeps the rules of a group whose name is cleared and retyped, one letter at a time", () => {
    let d = renameGroup(draftOf(doc()), 0, "");
    expect(d.groups[0]!.name).toBe("");
    for (const typed of ["b", "ba", "backup"]) d = renameGroup(d, 0, typed);
    expect(d.groups[0]!.name).toBe("backup");
    expect(d.rules.map((r) => r.group)).toEqual(["backup", "backup"]);
  });
  it("moves nothing when two groups are blank and the choice would be a guess", () => {
    let d = renameGroup(draftOf(doc()), 0, "");
    d = {...d, groups: [...d.groups, newGroup("")]};
    d = renameGroup(d, 1, "extra");
    expect(d.rules.map((r) => r.group)).toEqual(["main", "main"]);
  });
  it("leaves a rule naming no group when its group is removed, which the check then names", () => {
    const d = removeGroup(draftOf(doc()), 0);
    expect(d.groups).toEqual([]);
    expect(d.rules.map((r) => r.group)).toEqual(["", ""]);
  });
});
