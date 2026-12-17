import {describe, expect, it} from "vitest";

import {claimFixture, erasureFixture, feedbackFixture, TENANT_A, TENANT_B, tenantFixture} from "./p7Fixtures.ts";
import {createP7Mock, createSupportMock, STEP_UP_TOKEN} from "./p7Mock.ts";
import type {MockCall} from "./mock.ts";

// The model of `p7Mock.ts` keeps the rules the pages show (13.7); a spec drives a whole flow on it, so its refusals are what a page meets.
const call = (method: string, path: string, over: Partial<MockCall> = {}): MockCall => ({method, path, query: new URLSearchParams(), headers: {}, body: undefined, pageUrl: "", ...over}) as MockCall;
const status = (reply: unknown) => (reply as {status?: number}).status ?? 200;
const code = (reply: unknown) => (reply as {body: {code: string}}).body.code;
const run = (mock: ReturnType<typeof createP7Mock>, key: string, c: MockCall) => (mock.handlers as Record<string, (c: MockCall) => unknown>)[key]!(c);

describe("the P7 mock", () => {
  it("asks the fresh window only when it is set, and opens it on the fresh route", () => {
    const mock = createP7Mock({freshRequired: true});
    const suspend = () => run(mock, "POST /tenants/{tenant_id}:suspend", call("POST", `/tenants/${TENANT_A}:suspend`, {body: {reason: "support"}}));
    expect(code(suspend())).toBe("totp_fresh_required");
    run(mock, "POST /auth/totp/fresh", call("POST", "/auth/totp/fresh", {body: {code: "123456"}}));
    expect(status(suspend())).toBeLessThan(400);
    expect(mock.state.writes).toEqual(["POST /tenants/{tenant_id}:suspend"]);
  });

  it("asks the step-up token on a delete, and a token of the route opens it", () => {
    const mock = createP7Mock({stepUp: true});
    const del = (headers: Record<string, string> = {}) => run(mock, "POST /tenants/{tenant_id}:delete", call("POST", `/tenants/${TENANT_A}:delete`, {headers, body: {reason: "legal", phone: "+989120001001", keep_analytics: false}}));
    expect(code(del())).toBe("step_up_required");
    expect(status(del({"x-ctrlz-step-up": STEP_UP_TOKEN}))).toBeLessThan(400);
  });

  it("refuses a password reset for a user with no second factor", () => {
    const mock = createP7Mock();
    const reply = run(mock, "POST /tenants/{tenant_id}/users/{user_id}:reset", call("POST", `/tenants/${TENANT_A}/users/${mock.state.tenants[0]!.user_id}:reset`, {body: {kind: "password", reason: "support"}}));
    expect(code(reply)).toBe("use_forgot_password");
    expect(mock.state.writes).toEqual([]);
  });

  it("answers a child of another tenant with 404 and moves nothing", () => {
    const mock = createP7Mock({claims: [claimFixture({tenant_id: TENANT_B, state: "suspended"})]});
    const before = JSON.stringify(mock.state.claims);
    const reply = run(mock, "POST /tenants/{tenant_id}/ip-claims/{claim_id}:lift", call("POST", `/tenants/${TENANT_A}/ip-claims/${mock.state.claims[0]!.id}:lift`, {body: {reason: "support"}}));
    expect(status(reply)).toBe(404);
    expect(JSON.stringify(mock.state.claims)).toBe(before);
  });

  it("will not delete the default plan or one with accounts, and keeps the count of plans", () => {
    const mock = createP7Mock();
    for (const plan of mock.state.plans) expect(status(run(mock, "DELETE /plans/{id}", call("DELETE", `/plans/${plan.id}`)))).toBe(409);
    expect(mock.state.plans).toHaveLength(2);
  });

  it("reads a user list by the digits of a phone and refuses a query that is neither", () => {
    const mock = createP7Mock({tenants: [tenantFixture(), tenantFixture({tenant_id: TENANT_B, phone_e164: "+989350002002"})]});
    const list = (q: string) => run(mock, "GET /users", call("GET", "/users", {query: new URLSearchParams({q})})) as {body: {items: unknown[]}};
    expect(list("9350").body.items).toHaveLength(1);
    expect(status(list("hello"))).toBe(400);
  });

  it("makes a user on the default plan when the body names none, and on the named plan otherwise", () => {
    const mock = createP7Mock();
    const create = (body: Record<string, unknown>) => run(mock, "POST /users", call("POST", "/users", {body})) as {status: number; body: {tenant_id: string}};
    const first = create({phone: "09121110001", locale: "fa"});
    const other = mock.state.plans.find((p) => !p.is_default)!;
    const second = create({phone: "09121110002", locale: "fa", plan_id: other.id});
    expect(first.status).toBe(201);
    expect(mock.state.tenants.find((t) => t.tenant_id === first.body.tenant_id)?.plan_id).toBe(mock.state.plans.find((p) => p.is_default)!.id);
    expect(mock.state.tenants.find((t) => t.tenant_id === second.body.tenant_id)?.plan_id).toBe(other.id);
    expect(code(create({phone: "09121110002", locale: "fa"}))).toBe("phone_unavailable");
    expect(mock.state.writes).toEqual(["POST /users", "POST /users"]);
  });

  it("shows the effective limit of a tenant with an override, and a plan write moves no account row", () => {
    const mock = createP7Mock();
    const b = mock.state.tenants.find((t) => t.tenant_id === TENANT_B)!;
    expect(b.limits.find((l) => l.key === "max_profiles")).toMatchObject({limit: 50, custom: true});
    const before = JSON.stringify(mock.state.tenants);
    const plan = mock.state.plans[1]!;
    const reply = run(mock, "PUT /plans/{id}", call("PUT", `/plans/${plan.id}`, {body: {name: plan.name, description: "More room"}}));
    expect(status(reply)).toBeLessThan(400);
    expect(JSON.stringify(mock.state.tenants)).toBe(before);
  });

  it("lists only the erasures of the model and the feedback of one tenant when asked", () => {
    const mock = createP7Mock({erasures: [erasureFixture()], feedback: [feedbackFixture(), feedbackFixture({tenant_id: TENANT_B})]});
    const list = run(mock, "GET /feedback", call("GET", "/feedback", {query: new URLSearchParams({tenant_id: TENANT_B})})) as {body: {items: {tenant_id: string}[]}};
    expect(list.body.items.map((i) => i.tenant_id)).toEqual([TENANT_B]);
    expect((run(mock, "GET /erasures", call("GET", "/erasures")) as {body: {items: unknown[]}}).body.items).toHaveLength(1);
  });
});

describe("the support mock", () => {
  it("takes a message at the top of the list and keeps what was sent", () => {
    const mock = createSupportMock();
    const handlers = mock.handlers as Record<string, (c: MockCall) => unknown>;
    expect(status(handlers["POST /feedback"]!(call("POST", "/feedback", {body: {kind: "contact", body: "hello"}})))).toBe(204);
    const list = handlers["GET /feedback"]!(call("GET", "/feedback")) as {body: {items: {body: string}[]}};
    expect(list.body.items.map((i) => i.body)).toEqual(["hello"]);
    expect(mock.state.sent).toEqual([{kind: "contact", body: "hello"}]);
  });
});
