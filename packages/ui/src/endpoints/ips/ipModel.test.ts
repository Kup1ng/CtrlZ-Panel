import {describe, expect, it} from "vitest";

import {claimLinkParts, claimScriptLine, emptiesRequire, hasActiveClaim, hasAutoDelete, hostDeleteEmptiesStack, isDnsName, looksLikeCidr, parseCidrs, protectionOf, releaseEmptiesStack, setBySupport} from "./ipModel.ts";

describe("an address or a subnet (T-262)", () => {
  it("accepts IPv4 and IPv6 addresses and prefixes", () => {
    for (const ok of ["203.0.113.7", "198.51.100.0/24", "2001:db8::/48", "::1", "fe80::1", "2001:db8:0:0:0:0:0:1", "::ffff:192.0.2.1"]) expect(looksLikeCidr(ok), ok).toBe(true);
  });
  it("refuses what is not one", () => {
    for (const bad of ["", "300.1.1.1", "1.2.3", "1.2.3.4/33", "2001:db8::/129", "a.b.c.d", "1.2.3.4/", "1.2.3.4/x", ":::1", "1::2::3", "hello", "1.2.3.4/24/1"]) expect(looksLikeCidr(bad), bad).toBe(false);
  });
});

describe("a list of them", () => {
  it("splits on lines, commas and spaces, reads Persian digits, drops repeats and marks the bad ones", () => {
    const parsed = parseCidrs("203.0.113.7, ۱۹۸.۵۱.۱۰۰.۰/۲۴\n203.0.113.7;nope\n2001:db8::/48");
    expect(parsed.items).toEqual(["203.0.113.7", "198.51.100.0/24", "nope", "2001:db8::/48"]);
    expect(parsed.bad).toEqual([{index: 2, text: "nope"}]);
    expect(parsed.tooMany).toBe(false);
  });
  it("counts 100 at most", () => {
    const many = Array.from({length: 101}, (_, i) => `10.0.${Math.floor(i / 250)}.${i % 250}`).join(" ");
    expect(parseCidrs(many).tooMany).toBe(true);
    expect(parseCidrs(many.split(" ").slice(0, 100).join(" ")).tooMany).toBe(false);
  });
});

describe("the protections of an authorized address (T-263)", () => {
  it("protects the current address, and the last one while Require is on and the list is complete", () => {
    expect(protectionOf({is_current: true}, false, 5, true)).toBe("current");
    expect(protectionOf({is_current: false}, true, 1, true)).toBe("last");
    expect(protectionOf({is_current: false}, true, 1, false)).toBeNull();
    expect(protectionOf({is_current: false}, false, 1, true)).toBeNull();
    expect(protectionOf({is_current: false}, true, 2, true)).toBeNull();
  });
  it("sees a selection that would empty the list under Require", () => {
    expect(emptiesRequire(true, 3, true, 3)).toBe(true);
    expect(emptiesRequire(true, 3, true, 2)).toBe(false);
    expect(emptiesRequire(false, 3, true, 3)).toBe(false);
    expect(emptiesRequire(true, 3, false, 3)).toBe(false);
  });
});

const VALUE = "q3w4e5r6t7y2u3i4o5p6a7s2d3";
const URL_OK = `https://verify.example.test/c/${VALUE}`;

describe("the claim link and its script line (D82, p3 7.5)", () => {
  it("takes the host and the value of a link of the right shape", () => {
    expect(claimLinkParts(URL_OK)).toEqual({host: "verify.example.test", value: VALUE});
  });
  it("refuses any other shape: a query, a port, a user, another path, a short or upper-case value, plain http", () => {
    for (const url of [`${URL_OK}?x=1`, `${URL_OK}#x`, `https://verify.example.test:8443/c/${VALUE}`, `https://u@verify.example.test/c/${VALUE}`, `https://verify.example.test/x/${VALUE}`, `https://verify.example.test/c/${VALUE.slice(1)}`, `https://verify.example.test/c/${VALUE.toUpperCase()}`, `http://verify.example.test/c/${VALUE}`, "not a url", ""]) {
      expect(claimLinkParts(url), url).toBeNull();
      expect(claimScriptLine(url), url).toBeNull();
    }
  });
  it("writes the line of the spec: IPv4 only, a JSON body, the claim route of the claim host", () => {
    expect(claimScriptLine(URL_OK)).toBe(
      `curl -4 -fsS -H 'Content-Type: application/json' -d '{"link":"${VALUE}","confirm":true}' https://verify.example.test/api/v1/public/claim-link`,
    );
  });
  it("refuses shell characters and look-alikes in a host name", () => {
    for (const host of ["h.verify.z;id", "h.verify.a b", "h.verify.a|sh", "h.verify.a&id", "h.verify.a`id`", "h.verify.a$x", "h.verify.a\u202Eb", "h.verify.a\nb", "h.verify.a-"]) expect(isDnsName(host), host).toBe(false);
    expect(isDnsName("verify.example.test")).toBe(true);
  });
  it("sees a range set by support, and whether any address is active", () => {
    expect(setBySupport({source: "admin"})).toBe(true);
    expect(setBySupport({source: "link"})).toBe(false);
    expect(hasActiveClaim([{state: "suspended"}])).toBe(false);
    expect(hasActiveClaim([{state: "suspended"}, {state: "active"}])).toBe(true);
    expect(hasActiveClaim([])).toBe(false);
  });
  it("offers auto-delete on an active address made by a link only, because the sweep never ends a range set by support (W-r1-2)", () => {
    expect(hasAutoDelete({source: "link", state: "active"})).toBe(true);
    expect(hasAutoDelete({source: "admin", state: "active"})).toBe(false);
    expect(hasAutoDelete({source: "link", state: "suspended"})).toBe(false);
  });
});

describe("what a release or a host delete takes away (S6-r3-5)", () => {
  it("a claim that holds a Plain DNS identity empties its stack only while Plain DNS is on", () => {
    expect(releaseEmptiesStack(true, {state: "active"})).toBe(true);
    expect(releaseEmptiesStack(true, {state: "suspended"})).toBe(false);
    expect(releaseEmptiesStack(false, {state: "active"})).toBe(false);
  });
  it("a host delete empties it under Require, or with Plain DNS on and a claim made from Dynamic DNS (cautious until the claims are read)", () => {
    expect(hostDeleteEmptiesStack(true, false, [])).toBe(true);
    expect(hostDeleteEmptiesStack(false, false, undefined)).toBe(false);
    expect(hostDeleteEmptiesStack(false, true, undefined)).toBe(true);
    expect(hostDeleteEmptiesStack(false, true, [{state: "active", source: "manual"}])).toBe(false);
    expect(hostDeleteEmptiesStack(false, true, [{state: "active", source: "ddns"}])).toBe(true);
    expect(hostDeleteEmptiesStack(false, true, [{state: "suspended", source: "ddns"}])).toBe(false);
  });
});
