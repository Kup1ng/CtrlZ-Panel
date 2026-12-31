import {afterEach, describe, expect, it} from "vitest";

import {createApiClient} from "./core.ts";
import {ApiError} from "./errors.ts";
import type {paths} from "./generated/panel";
import {forgetStepUp, hasStepUp, parseStepUpText, rememberStepUp, STEP_UP_HEADER, stepUpTargetOf, stepUpText, takeStepUp} from "./stepUp.ts";

// AUTH 3.5a. The token of a step-up waits in memory for the request it was made for, goes out on that one request and is gone.

const BASE = "http://panel.test/api/v1";
const json = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), {status, headers: {"content-type": "application/json"}});

function server(answer: (request: Request) => Response) {
  const seen: Request[] = [];
  const fetch = async (request: Request) => {
    seen.push(request.clone());
    return answer(request);
  };
  return {fetch, seen};
}

afterEach(() => forgetStepUp());

describe("the target of a request", () => {
  it("is the method and the path below the base URL, with no query", () => {
    expect(stepUpTargetOf(new Request(`${BASE}/account/passkeys/abc?x=1`, {method: "delete"}), BASE)).toBe("DELETE /account/passkeys/abc");
    expect(stepUpTargetOf(new Request("http://panel.test/api/v1/xray-configs/1:reveal", {method: "POST"}), "/api/v1")).toBe("POST /xray-configs/1:reveal");
    expect(stepUpTargetOf(new Request("http://panel.test/other/x", {method: "POST"}), BASE)).toBeUndefined();
  });

  it("round-trips through its text, and refuses a method that is no step-up", () => {
    const target = {method: "POST", path: "/api-tokens"} as const;
    expect(parseStepUpText(stepUpText(target))).toEqual(target);
    expect(parseStepUpText("GET /me")).toBeUndefined();
    expect(parseStepUpText("POST api-tokens")).toBeUndefined();
    expect(parseStepUpText("nonsense")).toBeUndefined();
  });
});

describe("the token on its request", () => {
  it("goes on the one request it was made for, once, and the slot is empty after", async () => {
    const s = server(() => json(201, {}));
    const api = createApiClient<paths>({baseUrl: BASE, fetch: s.fetch});
    rememberStepUp({method: "POST", path: "/api-tokens"}, "T".repeat(43));
    await api.GET("/me");
    expect(s.seen[0]?.headers.get(STEP_UP_HEADER)).toBeNull();
    expect(hasStepUp()).toBe(true); // another request did not take it
    await api.POST("/api-tokens", {body: {name: "x", kind: "read"}});
    expect(s.seen[1]?.headers.get(STEP_UP_HEADER)).toBe("T".repeat(43));
    expect(hasStepUp()).toBe(false);
    await api.POST("/api-tokens", {body: {name: "x", kind: "read"}});
    expect(s.seen[2]?.headers.get(STEP_UP_HEADER)).toBeNull();
  });

  it("is not sent to another method or another id of the same route", async () => {
    const s = server(() => json(204));
    const api = createApiClient<paths>({baseUrl: BASE, fetch: s.fetch});
    rememberStepUp({method: "DELETE", path: "/account/passkeys/0193f0e2-7c1a-7d00-8000-000000000001"}, "T".repeat(43));
    await api.DELETE("/account/passkeys/{id}", {params: {path: {id: "0193f0e2-7c1a-7d00-8000-000000000002"}, header: {}}});
    expect(s.seen[0]?.headers.get(STEP_UP_HEADER)).toBeNull();
    await api.DELETE("/account/passkeys/{id}", {params: {path: {id: "0193f0e2-7c1a-7d00-8000-000000000001"}, header: {}}});
    expect(s.seen[1]?.headers.get(STEP_UP_HEADER)).toBe("T".repeat(43));
  });

  it("is dropped by the request that takes it even when the answer is a refusal", async () => {
    const s = server(() => json(422, {code: "validation_failed"}));
    const api = createApiClient<paths>({baseUrl: BASE, fetch: s.fetch});
    rememberStepUp({method: "POST", path: "/api-tokens"}, "T".repeat(43));
    await expect(api.POST("/api-tokens", {body: {name: "x", kind: "read"}})).rejects.toBeInstanceOf(ApiError);
    expect(hasStepUp()).toBe(false);
  });
});

describe("a refused every-time route", () => {
  it("carries the request it was refused for, and only that", async () => {
    const s = server(() => json(403, {code: "step_up_required"}));
    const api = createApiClient<paths>({baseUrl: BASE, fetch: s.fetch});
    const failure = await api.DELETE("/account/passkeys/{id}", {params: {path: {id: "0193f0e2-7c1a-7d00-8000-000000000001"}, header: {}}}).catch((e: unknown) => e);
    expect(failure).toMatchObject({status: 403, code: "step_up_required", target: "DELETE /account/passkeys/0193f0e2-7c1a-7d00-8000-000000000001"});
  });

  it("is the same error with no target for any other code", async () => {
    const s = server(() => json(403, {code: "reauth_required"}));
    const api = createApiClient<paths>({baseUrl: BASE, fetch: s.fetch});
    const failure = await api.POST("/account/totp/disable", {params: {header: {}}}).catch((e: unknown) => e);
    expect(failure).toMatchObject({code: "reauth_required"});
    expect((failure as ApiError).target).toBeUndefined();
  });
});

describe("a page that keeps its own token (AU2-r1-3)", () => {
  it("takes the token for its target out of the slot, and only that one", () => {
    const target = {method: "POST", path: "/account/password"} as const;
    rememberStepUp(target, "T".repeat(43));
    expect(takeStepUp({method: "POST", path: "/api-tokens"})).toBeUndefined();
    expect(hasStepUp()).toBe(true); // a take for another target left it
    expect(takeStepUp(target)).toBe("T".repeat(43));
    expect(hasStepUp()).toBe(false);
    expect(takeStepUp(target)).toBeUndefined();
  });
});
