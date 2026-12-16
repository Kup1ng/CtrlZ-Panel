import {describe, expect, it} from "vitest";

import {closedLimits, deleteBlock, draftOf, draftProblem, emptyDraft, loweredLimits, planBody} from "./planParts.ts";

const plan = {
  name: "Free",
  description: "",
  max_profiles: 5,
  max_endpoints: 10,
  max_clients_per_endpoint: 100,
  max_authorized_ips: 10,
  max_api_tokens: 5,
  max_rules_per_request: 100,
  max_rules_per_profile: 500,
  max_wildcards_per_profile: 50,
  max_realtime_sessions: 2,
  max_publishes_per_hour: 60,
  max_ip_claims: 10,
};

describe("the editor of a plan", () => {
  it("is not saveable empty, and is once a name and every limit are there", () => {
    expect(draftProblem(emptyDraft())).toBe("name");
    expect(draftProblem({...emptyDraft(), name: "Plus"})).toBe("limit");
    expect(draftProblem(draftOf(plan))).toBeNull();
  });

  it("holds each limit to its maximum and to whole numbers from zero", () => {
    const d = draftOf(plan);
    expect(draftProblem({...d, limits: {...d.limits, max_realtime_sessions: 21}})).toBe("limit");
    expect(draftProblem({...d, limits: {...d.limits, max_realtime_sessions: 20}})).toBeNull();
    expect(draftProblem({...d, limits: {...d.limits, max_profiles: -1}})).toBe("limit");
    expect(draftProblem({...d, limits: {...d.limits, max_profiles: 1.5}})).toBe("limit");
    expect(draftProblem({...d, limits: {...d.limits, max_profiles: 0}})).toBeNull();
  });

  it("refuses a name that is only spaces and one that is too long", () => {
    expect(draftProblem({...draftOf(plan), name: "   "})).toBe("name");
    expect(draftProblem({...draftOf(plan), name: "x".repeat(65)})).toBe("name");
  });

  it("builds a body with a trimmed name and the eleven numbers", () => {
    const body = planBody({...draftOf(plan), name: "  Free  "});
    expect(body.name).toBe("Free");
    expect(body.max_ip_claims).toBe(10);
    expect(Object.keys(body)).toHaveLength(13);
  });

  it("names the limits an edit lowers and the ones it closes", () => {
    const d = draftOf(plan);
    const edited = {...d, limits: {...d.limits, max_profiles: 3, max_endpoints: 0, max_api_tokens: 9}};
    expect(loweredLimits(plan, edited)).toEqual(["max_profiles", "max_endpoints"]);
    expect(closedLimits(edited)).toEqual(["max_endpoints"]);
    expect(loweredLimits(null, edited)).toEqual([]);
  });
});

describe("deleting a plan", () => {
  it("says why a default plan and a plan with tenants stay", () => {
    expect(deleteBlock({is_default: true, tenants: 0})).toBe("default");
    expect(deleteBlock({is_default: false, tenants: 2})).toBe("in_use");
    expect(deleteBlock({is_default: false, tenants: 0})).toBeNull();
  });
});
