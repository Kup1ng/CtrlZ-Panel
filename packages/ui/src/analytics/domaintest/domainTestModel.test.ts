import {describe, expect, it} from "vitest";

import {
  categoryGroup,
  decidingStep,
  detailKey,
  headerFlags,
  knownFlags,
  latencyMs,
  locationTrouble,
  profileOfSlot,
  rcodeName,
  rcodeTextKey,
  reasonKind,
  refKind,
  reportContext,
  reportKind,
  shownAction,
  showsBlockPage,
  stageNumber,
} from "./domainTestModel.ts";

describe("refKind reads the grammar of wire.ParseDecisionRef and nothing else", () => {
  it.each([
    ["", "none"],
    ["rule:" + "ab".repeat(16), "rule"],
    ["service:104", "service"],
    ["filter:12", "filter"],
    ["exfiltration", "exfiltration"],
    ["default", "default"],
    ["system", "system"],
    ["degraded", "degraded"],
    ["rule:xyz", "none"],
    ["service:", "none"],
    ["Default", "none"],
  ])("%s is %s", (ref, kind) => expect(refKind(ref)).toBe(kind));
});

describe("reasonKind", () => {
  it("lets the reference say degraded and exfiltration, which share a stage with other causes", () => {
    expect(reasonKind({stage: "soft_disabled", decision_ref: "degraded"})).toBe("degraded");
    expect(reasonKind({stage: "filter", decision_ref: "exfiltration"})).toBe("exfiltration");
    expect(reasonKind({stage: "filter", decision_ref: "filter:3"})).toBe("filter");
    expect(reasonKind({stage: "soft_disabled", decision_ref: ""})).toBe("soft_disabled");
    expect(reasonKind({stage: "none", decision_ref: ""})).toBe("none");
  });
});

describe("shownAction", () => {
  it("reads a cut before the action, which a cut answer does not have (p4-nodes 7.6a)", () => {
    expect(shownAction({action: "none", decision_ref: "degraded", rcode: 2})).toBe("cut");
    expect(shownAction({action: "none", decision_ref: "default", rcode: 2})).toBe("none");
    expect(shownAction({action: "block", decision_ref: "filter:3", rcode: 0})).toBe("block");
    expect(reportKind(shownAction({action: "bypass", decision_ref: "degraded", rcode: 2}))).toBeUndefined();
  });

  it("does not read a cut into a degraded answer that was not SERVFAIL, the unfiltered one of an earlier node", () => {
    for (const rcode of [0, 3]) expect(shownAction({action: "bypass", decision_ref: "degraded", rcode})).toBe("bypass");
  });
});

describe("stage numbers are those of shared/policy", () => {
  it("counts from none to soft_disabled", () => {
    expect(["none", "rule", "geo", "service", "filter", "default", "system", "soft_disabled"].map((s) => stageNumber(s as never))).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
  });
});

describe("categoryGroup follows shared contract 9.5", () => {
  it.each([
    [0, "uncategorized"],
    [1, "filters"],
    [20, "filters"],
    [21, "unknown"],
    [100, "unknown"],
    [101, "services"],
    [112, "services"],
    [113, "unknown"],
  ])("%i is %s", (n, group) => expect(categoryGroup(n)).toBe(group));
});

describe("decidingStep", () => {
  const step = (level: number, stage: "rule" | "geo" | "service" | "default", hit: boolean) => ({level, stage, slot: 1, hit, detail: ""});
  it("is the last matching step of the stage the result names", () => {
    const trace = [step(1, "rule", false), step(2, "geo", false), step(3, "service", true)];
    expect(decidingStep(trace, "service")).toBe(2);
  });
  it("takes the last one when a CNAME hop matched the same stage before it", () => {
    const trace = [step(0, "rule", true), step(1, "rule", true)];
    expect(decidingStep(trace, "rule")).toBe(1);
  });
  it("is -1 when no step says so", () => {
    expect(decidingStep([step(1, "rule", false)], "rule")).toBe(-1);
    expect(decidingStep([], "system")).toBe(-1);
  });
});

describe("words of the answer", () => {
  it("names the common response codes and leaves the others as numbers", () => {
    expect(rcodeName(0)).toBe("NOERROR");
    expect(rcodeName(3)).toBe("NXDOMAIN");
    expect(rcodeName(9)).toBeUndefined();
    expect(rcodeTextKey(5)).toBe("5");
    expect(rcodeTextKey(4)).toBe("other");
  });
  it("lists the header bits that are set, in the order of a DNS tool", () => {
    expect(headerFlags({rd: true, ra: false, ad: true, cd: false})).toEqual(["rd", "ad"]);
    expect(headerFlags({rd: false, ra: false, ad: false, cd: false})).toEqual([]);
  });
  it("shows only the policy flags it has words for, in declaration order", () => {
    expect(knownFlags(["safe_search", "future_flag", "via_cname"])).toEqual(["via_cname", "safe_search"]);
  });
  it("words a trace detail, and reads a service step by whether it matched", () => {
    expect(detailKey("no custom rule", false)).toBe("noRule");
    expect(detailKey("service", true)).toBe("service");
    expect(detailKey("service", false)).toBe("noService");
    expect(detailKey("something new", true)).toBeUndefined();
  });
  it("rounds the time to a tenth of a millisecond and never shows a real query as zero", () => {
    expect(latencyMs(3_400)).toBe(3.4);
    expect(latencyMs(40)).toBe(0.1);
    expect(latencyMs(0)).toBe(0);
  });
});

// Mutant: a down location and one that left the set read the same, or a flag on another action says either.
describe("what location_unavailable means", () => {
  it("is told by the action", () => {
    expect(locationTrouble({action: "redirect", flags: ["location_unavailable"]})).toBe("down");
    expect(locationTrouble({action: "bypass", flags: ["via_cname", "location_unavailable"]})).toBe("direct");
    expect(locationTrouble({action: "block", flags: ["location_unavailable"]})).toBeNull();
    expect(locationTrouble({action: "redirect", flags: []})).toBeNull();
  });
});

describe("what a report can carry", () => {
  it("is a false positive for Block, a false negative for Bypass, and nothing for the rest", () => {
    expect(reportKind("block")).toBe("false_positive");
    expect(reportKind("bypass")).toBe("false_negative");
    expect(reportKind("redirect")).toBeUndefined();
    expect(reportKind("none")).toBeUndefined();
  });
  it("chooses the profile of the slot, the first when the result names none", () => {
    const endpoint = {profile_id: "p1", profile2_id: "p2"};
    expect(profileOfSlot(endpoint, 1)).toBe("p1");
    expect(profileOfSlot(endpoint, 2)).toBe("p2");
    expect(profileOfSlot(endpoint, 0)).toBe("p1");
    expect(profileOfSlot({profile_id: "p1"}, 2)).toBe("p1");
  });
  it("sends the fields the schema bounds only when they fit", () => {
    const result = {action: "block", stage: "rule", decision_ref: "rule:" + "ab".repeat(16)} as const;
    expect(reportContext({domain: "ads.example", endpointId: "e", profileId: "p", result})).toEqual({
      domain: "ads.example",
      endpoint_id: "e",
      profile_id: "p",
      action: "block",
      stage: 1,
      ref: result.decision_ref,
    });
    const odd = reportContext({domain: "Ads Example", endpointId: "e", profileId: "p", result: {action: "none", stage: "default", decision_ref: "x".repeat(65)}});
    expect(odd).toEqual({endpoint_id: "e", profile_id: "p", stage: 5});
  });
});

describe("showsBlockPage (p4b-proxy 5.7)", () => {
  const page = {action: "block" as const, decision_ref: "default", rcode: 0, answers: [{type: "A", ttl: 60, data: "203.0.113.35"}]};
  const branded = {block_response: {mode: "branded"}};
  const custom = {block_response: {mode: "custom"}};

  it("is true for a block that answers with an address under a Branded profile", () => {
    expect(showsBlockPage(page, [branded])).toBe(true);
    // Only a client's or a schedule's profile can be Branded here, and it is not read.
    expect(showsBlockPage(page, [{}])).toBe(true);
  });

  // Mutants: the second profile's mode wins over the first's, or a Custom address is called a page.
  it("takes the Block Response of the first profile that sets one, and never calls a Custom address a page", () => {
    expect(showsBlockPage(page, [custom, branded])).toBe(false);
    expect(showsBlockPage(page, [branded, custom])).toBe(true);
    expect(showsBlockPage(page, [{}, custom])).toBe(false);
  });

  // Mutant: the note beside 0.0.0.0, a Bypass, an AAAA answer, or before the profiles are read.
  it("is false without a page", () => {
    expect(showsBlockPage({...page, answers: [{type: "A", ttl: 60, data: "0.0.0.0"}]}, [branded])).toBe(false);
    expect(showsBlockPage({...page, answers: [{type: "AAAA", ttl: 60, data: "::"}]}, [branded])).toBe(false);
    expect(showsBlockPage({...page, action: "bypass"}, [branded])).toBe(false);
    expect(showsBlockPage(page, [branded, undefined])).toBe(false);
  });
});
